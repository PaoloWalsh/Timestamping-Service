# TODO: Implementazione Server (TSA)

### 1. Initial State (Configurazione Locale)
- [ ] Inizializzare la struttura dati in memoria (es. `std::unordered_map`) per caricare il database utenti: `(username, hash_password, nc, nr)`.
- [ ] Caricare in memoria la chiave privata di handshake: `server_privKc.pem`.
- [ ] Caricare in memoria la chiave privata di timestamping: `server_privKts.pem` (necessaria per firmare i token).

### 2. Setup di Rete (Master Socket)
- [ ] Creare il socket TCP (Master Socket) e impostare l'opzione `SO_REUSEADDR`.
- [ ] Effettuare la `bind()` sulla porta definita e mettere il socket in `listen()`.
- [ ] Preparare la struttura dati `fd_set` per la system call `select()`.
- [ ] Creare una struttura dati (es. `std::map<int, Session>`) per tenere traccia dei client. La struct `Session` deve contenere: `Client_Write_Key`, `Server_Write_Key`, `Seq_C`, `Seq_S` e lo `username` autenticato.

### 3. L'Event Loop Principale (Select & Teardown)
- [ ] Entrare in un ciclo infinito `while(true)`.
- [ ] Chiamare la `select()` per monitorare il Master Socket e tutti i socket dei client.
- [ ] **Nuova Connessione (Master Socket leggibile):**
    - [ ] Accettare la connessione con `accept()`.
    - [ ] Invocare `perform_server_handshake()` sul nuovo socket.
    - [ ] Calcolare l'hash della password ricevuta e verificarlo nel DB.
    - [ ] Se OK: Creare la `Session`, aggiungerla alla mappa, aggiungere il socket alla `select()`. Inviare M4 (OK).
    - [ ] Se KO: Rifiutare, chiudere il socket e pulire la RAM.
- [ ] **Gestione Disconnessioni (Client Socket restituisce 0 o -1 da `recv`):**
    - [ ] Recuperare la `Session` dalla mappa.
    - [ ] **[PFS Cleanup]** Azzerare `Client_Write_Key` e `Server_Write_Key` con `OPENSSL_cleanse()`.
    - [ ] Rimuovere il socket da `fd_set` con `FD_CLR()`.
    - [ ] Chiudere il socket con `close()`.
    - [ ] Eliminare la `Session` dalla mappa per evitare memory leak.
- [ ] **Richiesta Applicativa (Client Socket leggibile > 0 byte):**
    - [ ] Decifrare e validare il pacchetto AES-GCM (controllando `Seq_C`).
    - [ ] Estrarre il comando ed eseguire l'Operazione 1 o l'Operazione 2.

### 4. Timestamp Request (Operazione 1)
- [ ] Estrarre l'hash del file dal pacchetto decifrato.
- [ ] Verificare che l'utente abbia timestamp disponibili ($nr > 0$). Se $nr == 0$, inviare errore.
- [ ] Ottenere il tempo corrente del server in modo sicuro.
- [ ] Calcolare la firma digitale (ECDSA) con `server_privKts.pem` su: `(hash || tempo)`.
- [ ] Generare il pacchetto di risposta: `[CMD_TIMESTAMP_OK] [hash] [tempo] [firma]`.
- [ ] Aggiornare il DB: $nc = nc + 1$, $nr = nr - 1$.
- [ ] Cifrare con AES-GCM (usando `Server_Write_Key` e `Seq_S`).
- [ ] Inviare il pacchetto al client.

### 5. Balance Request (Operazione 2)
- [ ] Recuperare $nc$ e $nr$ dal database.
- [ ] Generare il pacchetto di risposta: `[CMD_BALANCE_OK] [nc] [nr]`.
- [ ] Cifrare con AES-GCM (usando `Server_Write_Key` e `Seq_S`).
- [ ] Inviare il pacchetto al client.