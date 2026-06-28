# TODO: Implementazione Secure Channel (TSS)

Questa lista traccia i passaggi esatti per implementare l'handshake crittografico personalizzato e l'autenticazione tramite socket TCP in C/C++.

### Fase 1: Inizializzazione (Client -> Server)
Il client avvia la comunicazione generando i suoi parametri temporanei per lo scambio di chiavi e inviando i primi dati in chiaro.

- [ ] **[Network]** Definire la struttura binaria dell'header di base per i pacchetti di rete (es. 4 byte iniziali per la lunghezza del payload).
- [ ] **Client:** Generare la chiave pubblica effimera ECDH $Pub_{E,c}$ (es. utilizzando la curva X25519).
- [ ] **Client:** Generare un Nonce Casuale $N_c$ (es. 16 byte generati tramite `RAND_bytes`).
- [ ] **Client:** Inviare **M1** (preceduto dalla sua lunghezza): invio di $N_c$ e $Pub_{E,c}$ in chiaro.

### Fase 2: Scambio e Autenticazione Server (Server -> Client)
Il server riceve i dati, genera i propri parametri temporanei, calcola il segreto condiviso, e dimostra la sua identità firmando il transcript dell'handshake.

- [ ] **Server:** Ricevere M1, estrarre e salvare $N_c$ e $Pub_{E,c}$.
- [ ] **Server:** Generare un nonce casuale $N_s$.
- [ ] **Server:** Generare la chiave pubblica effimera ECDH $Pub_{E,s}$.
- [ ] **Server:** Calcolare il segreto condiviso (Shared Secret) utilizzando la propria chiave privata effimera e la $Pub_{E,c}$ del client.
- [ ] **Server:** Calcolare la firma digitale (ECDSA) con la chiave privata a lungo termine `privKc` sul transcript completo dell'handshake: $T = (PubKc \parallel N_s \parallel Pub_{E,c} \parallel N_c)$.
- [ ] **Server:** Inviare **M2** (preceduto dalla lunghezza): invio di $N_s$, $Pub_{E,s}$ e la **Firma Digitale**.

### Fase 3: Derivazione delle Chiavi (Operazioni Locali)
Non ci sono messaggi di rete in questa fase. Entrambe le parti calcolano le chiavi simmetriche in modo indipendente.

- [ ] **Client:** Ricevere M2 ed estrarre $N_s$, $Pub_{E,s}$ e la firma.
- [ ] **Client:** Caricare la chiave pubblica a lungo termine del server (`pubKc`) dal file locale (implementazione del *Public Key Pinning*).
- [ ] **Client:** Verificare la firma del server. **(Gestione Errore: se fallisce, chiudere immediatamente la socket e abortire).**
- [ ] **Client:** Calcolare il segreto condiviso utilizzando la propria chiave privata effimera e la $Pub_{E,s}$ ricevuta dal server.
- [ ] **Client & Server:** Utilizzare HKDF (con SHA-256) passando il segreto condiviso per derivare due chiavi simmetriche distinte: `Client_Write_Key` e `Server_Write_Key`.
- [ ] **Client & Server:** Inizializzare i rispettivi contatori per il Sequence Number (es. `Seq_C = 1`, `Seq_S = 1`).

### Fase 4: Autenticazione Utente & Key Confirmation (Client <-> Server)
Il canale ora è cifrato. Il client si autentica a livello applicativo e il server conferma implicitamente la corretta derivazione delle chiavi.

- [ ] **Client:** Preparare il payload `(username, password)` (es. applicando un padding fisso a 32 byte per nascondere la lunghezza reale della password).
- [ ] **Client:** Cifrare il payload con **AES-GCM** utilizzando la `Client_Write_Key`. Inserire `Seq_C` nel campo AAD. Generare il Tag di autenticazione.
- [ ] **Client:** Inviare **M3** (preceduto dalla lunghezza): struttura `[IV] [Tag] [AAD=Seq_C] [Payload Cifrato]`.
- [ ] **Server:** Ricevere M3. Tentare la decifratura e la validazione AES-GCM usando la `Client_Write_Key`.
- [ ] **Server:** **[Security Check]** Verificare il Tag GCM e che il `Seq_C` ricevuto sia valido. Se fallisce, rifiutare e chiudere la connessione.
- [ ] **Server:** Estrarre in chiaro `(username, password)`. Calcolare l'hash della password (es. Argon2id o SHA-256 saltato) e confrontarlo con i dati nel database locale (es. `users_db.txt`).
- [ ] **Server:** Pulire immediatamente la memoria dalla password in chiaro (es. `OPENSSL_cleanse`).
- [ ] **Server:** Preparare l'esito dell'autenticazione (es. costante `STATUS_OK` o `STATUS_ERROR`).
- [ ] **Server:** Cifrare l'esito con AES-GCM utilizzando la `Server_Write_Key` e `Seq_S` come AAD.
- [ ] **Server:** Inviare **M4** (Risposta Autenticazione) al client.
- [ ] **Client & Server:** Incrementare i Sequence Number per essere pronti a gestire le successive richieste applicative (`Timestamp` e `Balance`).