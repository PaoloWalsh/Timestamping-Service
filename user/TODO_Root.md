## 1. Client-Side Functionalities (USER)

The client interacts with the Time Stamping Authority (TSA) to manage its account and request the issuance of cryptographic timestamps.

1. [ ] **Initial State**: It is assumed that the user is already registered and has an associated volume of timestamps.
2. [ ] **Authentication**: The user authenticates to the service by sending their previously assigned credentials `(username, password)`.
3. [ ] **Timestamp Request**: The client computes the hash of the data locally and sends it to the TSA. In response, it receives a signed token consisting of the tuple `<hash, time, signature>`.
4. [ ] **Balance Request (`Balance`)**: The client can request at any time the number of timestamps already consumed ($nc$) and those still available ($nr$).

## 2. Secure Channel (SECURE CHANNEL)

See Common