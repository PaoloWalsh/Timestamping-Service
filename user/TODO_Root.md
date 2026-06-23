## 1. Client-Side Functionalities (USER)

The client interacts with the Time Stamping Authority (TSA) to manage its account and request the issuance of cryptographic timestamps.

1. [ ] **Initial State**: It is assumed that the user is already registered and has an associated volume of timestamps.
2. [ ] **Authentication**: The user authenticates to the service by sending their previously assigned credentials `(username, password)`.
3. [ ] **Timestamp Request**: The client computes the hash of the data locally and sends it to the TSA. In response, it receives a signed token consisting of the tuple `<hash, time, signature>`.
4. [ ] **Balance Request (`Balance`)**: The client can request at any time the number of timestamps already consumed ($nc$) and those still available ($nr$).

## 2. Secure Channel (SECURE CHANNEL)

Communication between the Client and the TSA must take place within an encrypted channel established before any application-level operation.

1. [ ] **Mandatory Security Properties**:
    * **Perfect Forward Secrecy (PFS)**: Guaranteed via an ephemeral key exchange (e.g., ECDHE).
    * **Integrity and Non-Malleability**: Guaranteed through the use of authenticated symmetric ciphers (e.g., AES-GCM).
    * **No-Replay**: Guaranteed by implementing message counters (Sequence Numbers) or time-based nonces.
2. [ ] **Mutual Authentication Mechanism**:
    1.  **Channel Level**: The client authenticates the server's identity by verifying the possession of the public key `pubKc` during the initial handshake.
    2.  **Application Level**: Once the channel is encrypted and protected, the client securely sends the credentials `(username, password)` to authenticate itself to the server.