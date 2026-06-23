## 1. Server-Side Functionalities (TSA)

The server acts as a trusted third party, manages the states of registered users, and issues time signatures.

1. [ ] **Key Management**: The service is equipped with two distinct pairs of asymmetric keys:
    1.  `(pubKc, privKc)`: Used exclusively to establish the secure communication channel.
    2.  `(pubKts, privKts)`: Used exclusively to digitally sign the timestamp bundle.
2. [ ] **User Management (Initialization)**: User accounts, along with their credentials and initial timestamp volume, are pre-configured on the server (via memory configuration or a local file).
* **Service Provisioning `Timestamp(hash)`**:
    * Verifies the user's authenticity.
    * Checks the availability of the requested timestamps in the user's balance.
    * If the volume is exhausted, the operation fails.
    * If available, it generates the timestamp by concatenating `(hash || time)` and signs the bundle using `privKts`.
3. [ ] **Service Provisioning `Balance()`**: Returns the tuple `(nc, nr)` corresponding to the specific user's consumption.


## 2. Secure Channel (SECURE CHANNEL)

Communication between the Client and the TSA must take place within an encrypted channel established before any application-level operation.

1. [ ] **Mandatory Security Properties**:
    * **Perfect Forward Secrecy (PFS)**: Guaranteed via an ephemeral key exchange (e.g., ECDHE).
    * **Integrity and Non-Malleability**: Guaranteed through the use of authenticated symmetric ciphers (e.g., AES-GCM).
    * **No-Replay**: Guaranteed by implementing message counters (Sequence Numbers) or time-based nonces.
2. [ ] **Mutual Authentication Mechanism**:
    1.  **Channel Level**: The client authenticates the server's identity by verifying the possession of the public key `pubKc` during the initial handshake.
    2.  **Application Level**: Once the channel is encrypted and protected, the client securely sends the credentials `(username, password)` to authenticate itself to the server.