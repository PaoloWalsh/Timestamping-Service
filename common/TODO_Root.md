## 1. Secure Channel (SECURE CHANNEL)

Communication between the Client and the TSA must take place within an encrypted channel established before any application-level operation.

1. [ ] **Mandatory Security Properties**:
    * **Perfect Forward Secrecy (PFS)**: Guaranteed via an ephemeral key exchange (e.g., ECDHE).
    * **Integrity and Non-Malleability**: Guaranteed through the use of authenticated symmetric ciphers (e.g., AES-GCM).
    * **No-Replay**: Guaranteed by implementing message counters (Sequence Numbers) or time-based nonces.
2. [ ] **Mutual Authentication Mechanism**:
    1.  **Channel Level**: The client authenticates the server's identity by verifying the possession of the public key `pubKc` during the initial handshake.
    2.  **Application Level**: Once the channel is encrypted and protected, the client securely sends the credentials `(username, password)` to authenticate itself to the server.