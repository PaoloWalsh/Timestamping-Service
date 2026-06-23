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

See Common