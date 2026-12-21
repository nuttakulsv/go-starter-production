# Split deployment

Set the same secret `INTERNAL_TOKEN` on the `api` and `identity` targets. Use a
random bearer token of at least 32 visible ASCII characters, such as a
base64url-encoded 32-byte random value. The `all` target does not require it.
Store it with the other deployment secrets. The API sends this credential to
identity on private session calls. Password changes also forward the user's
access token, which identity verifies independently.

`BIND_ADDRESS` selects the bind address of the public listener for every target.
It defaults to an empty value (all interfaces) for container deployments. For a
same-host deployment, set `BIND_ADDRESS=127.0.0.1` on identity, or use an address
on a private interface. The management listener has its own binding behavior.

Identity must sit on a private network accessible only to authorized workloads.
Do not publish its listener to the internet. Use an HTTPS proxy with workload
mTLS in addition to `INTERNAL_TOKEN` to protect both bearer credentials in
transit. Expose the API target to public clients, and use the restricted database
role in `roles.sql` for it. The API applies per-client IP rate limits to public
requests, and identity applies its own admission and password hashing limits.
