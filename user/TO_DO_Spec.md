# TODO: Implementazione Client (USER)

### 1. Initial State (Configurazione Locale)
- [ ] Il client dispone del file contenente le proprie credenziali hardcodate o lette da configurazione `(username, password)`.
- [ ] Il client ha salvato localmente il file `server_pubKc.pem` (per verificare l'identità del server durante l'handshake).
- [ ] Il client ha salvato localmente il file `server_pubKts.pem` (per verificare la firma dei timestamp).

### 2. Connessione e Setup
- [ ] Creazione del socket TCP verso IP e Porta del server.
- [ ] Invocazione della funzione `perform_client_handshake()` definita in `secure_channel.cpp`. 
    - *Nota:* Questa funzione internamente negozia la PFS, deriva le chiavi simmetriche e invia `(username, password)` in modo sicuro (Fase 4 del protocollo di rete).
- [ ] Verifica dell'esito: se la funzione ritorna errore o autenticazione fallita, chiudere il client con un messaggio d'errore.

### 3. Loop Interattivo (CLI)
- [ ] Implementare un ciclo `while(connesso)` che mostri un menu all'utente:
    1. Richiedi Timestamp
    2. Richiedi Saldo
    3. Esci (Chiude la socket e termina)

### 4. Timestamp Request (Operazione 1)
- [ ] Acquisire in input dall'utente il percorso del file da marcare.
- [ ] **Hash Locale:** Leggere il file e calcolare l'hash (es. SHA-256) utilizzando le API OpenSSL (es. `EVP_DigestInit_ex`, `EVP_DigestUpdate`).
- [ ] Preparare il pacchetto applicativo: inserire un byte di comando (es. `CMD_TIMESTAMP`) e l'hash calcolato.
- [ ] Cifrare il pacchetto con AES-GCM usando la `Client_Write_Key` e **incrementando il Sequence Number**.
- [ ] Inviare il pacchetto e attendere la ricezione di `<hash, time, signature>` cifrati.
- [ ] Decifrare la risposta. Se il comando è CMD_ERROR, stampare "Saldo insufficiente o errore server" e tornare al menu. Se è CMD_OK, procedere con l'estrazione di <hash, time, signature>.
- [ ] **Verifica Firma:** Usare `server_pubKts.pem` per verificare che la firma ricevuta corrisponda a `(hash || time)`.
- [ ] Salvare il token validato su disco (es. `{nome_file}_timestamp.bin`).

### 5. Balance Request (Operazione 2)
- [ ] Preparare il pacchetto applicativo con il byte di comando (es. `CMD_BALANCE`).
- [ ] Cifrare il pacchetto con AES-GCM usando la `Client_Write_Key` e **incrementando il Sequence Number**.
- [ ] Inviare la richiesta e attendere la risposta cifrata.
- [ ] Decifrare la risposta (verificando il Sequence Number del server `Seq_S`).
- [ ] Mostrare all'utente i valori estratti: Timestamp consumati ($nc$) e Timestamp disponibili ($nr$).

### 6. Chiusura Connessione (Operazione 3 - Esci)
- [ ] L'utente seleziona "Esci" dal menu interattivo della CLI.
- [ ] Inviare un pacchetto cifrato `CMD_DISCONNECT` al server (best practice).
- [ ] **[PFS Cleanup]** Sovrascrivere con zeri il buffer di memoria che contiene la `Client_Write_Key`, la `Server_Write_Key` e la password in chiaro usando `OPENSSL_cleanse()`.
- [ ] Chiudere la socket TCP chiamando `close(sockfd)`.
- [ ] Terminare il processo del client in modo pulito con `return 0;`.