package e2e

import (
	"fmt"
	"sync"
	"testing"
	"time"
)

const (
	parallel = 12
	rounds   = 15
)

func atOnce(n int, call func(int) reply) []reply {
	start := make(chan struct{})
	var ready, done sync.WaitGroup
	ready.Add(n)
	done.Add(n)
	replies := make([]reply, n)
	for i := range replies {
		go func() {
			defer done.Done()
			ready.Done()
			<-start
			replies[i] = call(i)
		}()
	}
	ready.Wait()
	close(start)
	done.Wait()
	return replies
}

func TestParallelRefresh(t *testing.T) { forPublicTargets(t, testParallelRefresh) }

func testParallelRefresh(t *testing.T) {
	pair := register(t, uniqueEmail(), originalPassword)
	replies := atOnce(parallel, func(i int) reply { return refresh(i, pair.RefreshToken) })
	winners, losers := 0, 0
	var successor string
	for _, r := range replies {
		if r.status == 200 {
			winners++
			successor = expectPair(t, r, 200).RefreshToken
		} else {
			expect(t, r, 401, "AUTH_REFRESH_REUSED")
			losers++
		}
	}
	if winners != 1 || losers != 11 {
		t.Fatalf("refresh wins=%d reuse=%d", winners, losers)
	}
	expect(t, refresh(1, successor), 401, "AUTH_REFRESH_REUSED")
	t.Logf("%d refreshes: %d win, %d reuse, successor revoked", parallel, winners, losers)
}

func TestReplayRace(t *testing.T) { forPublicTargets(t, testReplayRace) }

func testReplayRace(t *testing.T) {
	email := uniqueEmail()
	register(t, email, originalPassword)
	wins, escaped := 0, 0
	for round := 0; round < rounds; round++ {
		stolen := login(t, email, originalPassword).RefreshToken
		current := expectPair(t, refresh(0, stolen), 200).RefreshToken
		replies := atOnce(2, func(i int) reply {
			if i == 0 {
				return refresh(i, current)
			}
			return refresh(i, stolen)
		})
		expect(t, replies[1], 401, "AUTH_REFRESH_REUSED")
		rotation := replies[0]
		if rotation.status == 200 {
			wins++
			successor := expectPair(t, rotation, 200).RefreshToken
			if r := refresh(1, successor); r.status != 401 || r.code != "AUTH_REFRESH_REUSED" {
				escaped++
				t.Errorf("round %d: successor escaped replay: status %d code %q (%v)", round, r.status, r.code, r.err)
			}
		} else {
			expect(t, rotation, 401, "AUTH_REFRESH_REUSED")
		}
	}
	t.Logf("%d replay-vs-rotation rounds; %d rotations won, %d successors escaped revocation", rounds, wins, escaped)
}

func TestLogoutRace(t *testing.T) { forPublicTargets(t, testLogoutRace) }

func testLogoutRace(t *testing.T) {
	email := uniqueEmail()
	register(t, email, originalPassword)
	wins, escaped := 0, 0
	for round := 0; round < rounds; round++ {
		raw := login(t, email, originalPassword).RefreshToken
		replies := atOnce(2, func(i int) reply {
			if i == 0 {
				return refresh(i, raw)
			}
			// Logout is cheaper than rotation and would otherwise always win; a growing
			// head start for the rotation makes some rounds hit the window that matters.
			time.Sleep(time.Duration(round%8) * 400 * time.Microsecond)
			return logout(i, raw)
		})
		expect(t, replies[1], 204, "")
		rotation := replies[0]
		if rotation.status == 200 {
			wins++
			successor := expectPair(t, rotation, 200).RefreshToken
			if r := refresh(1, successor); r.status != 401 || r.code != "AUTH_REFRESH_REUSED" {
				escaped++
				t.Errorf("round %d: successor escaped logout: status %d code %q (%v)", round, r.status, r.code, r.err)
			}
		} else {
			expect(t, rotation, 401, "AUTH_REFRESH_REUSED")
		}
	}
	t.Logf("%d logout-vs-rotation rounds; %d rotations won, %d successors escaped revocation", rounds, wins, escaped)
	if wins == 0 {
		t.Error("no rotation won, so the race this test is about never happened")
	}
}

func TestPasswordChangeRace(t *testing.T) { forPublicTargets(t, testPasswordChangeRace) }

func testPasswordChangeRace(t *testing.T) {
	email := uniqueEmail()
	password := originalPassword
	register(t, email, password)
	totalRotations, escaped := 0, 0
	for round := 0; round < rounds; round++ {
		pair := login(t, email, password)
		stop, started, done := make(chan struct{}), make(chan struct{}), make(chan struct{})
		latest := pair
		var chainFailure reply
		rotations := 0
		go func() {
			defer close(done)
			// Complete the first rotation before the password-change request
			// starts, then keep rotating back to back until it finishes.
			r := refresh(1, latest.RefreshToken)
			if r.status != 200 || r.err != nil {
				chainFailure = r
				close(started)
				return
			}
			latest = r.pair
			rotations++
			close(started)
			for {
				select {
				case <-stop:
					return
				default:
				}
				r := refresh(1, latest.RefreshToken)
				if r.status != 200 || r.err != nil {
					chainFailure = r
					return
				}
				latest = r.pair
				rotations++
			}
		}()
		<-started
		next := fmt.Sprintf("password-%d-correct-horse", round)
		change := changePassword(pair, password, next)
		close(stop)
		<-done
		fresh := expectPair(t, change, 200)
		if chainFailure.err != nil || (chainFailure.status != 0 &&
			(chainFailure.status != 401 || chainFailure.code != "AUTH_REFRESH_INVALID")) {
			t.Errorf("round %d: refresh chain failed unexpectedly: %d %s %v", round, chainFailure.status, chainFailure.code, chainFailure.err)
		}
		if r := refresh(1, latest.RefreshToken); r.status != 401 || r.code != "AUTH_REFRESH_INVALID" {
			escaped++
			t.Errorf("round %d: refresh chain survived password change: %d %q (%v)", round, r.status, r.code, r.err)
		}
		if r := checkBearer(bearer(latest)); r.status != 401 || r.code != "AUTH_TOKEN_INVALID" {
			t.Errorf("round %d: old access token survived password change: %d %q (%v)", round, r.status, r.code, r.err)
		}
		expectBearer(t, bearer(fresh), "")
		totalRotations += rotations
		password = next
	}
	t.Logf("%d password-change-vs-refresh rounds; %d rotations, %d refresh chains escaped invalidation", rounds, totalRotations, escaped)
}

func TestParallelRegistration(t *testing.T) { forPublicTargets(t, testParallelRegistration) }

func testParallelRegistration(t *testing.T) {
	email := uniqueEmail()
	replies := atOnce(parallel, func(i int) reply {
		return post(i, "/v1/auth/register", map[string]string{
			"email": email, "password": originalPassword, "name": "Racer",
		}, "")
	})
	winners, conflicts := 0, 0
	for _, r := range replies {
		if r.status == 201 {
			winners++
			expectPair(t, r, 201)
		} else {
			expect(t, r, 409, "AUTH_EMAIL_TAKEN")
			conflicts++
		}
	}
	if winners != 1 || conflicts != 11 {
		t.Fatalf("register wins=%d conflicts=%d", winners, conflicts)
	}
	t.Logf("%d registrations: %d win, %d conflicts", parallel, winners, conflicts)
}
