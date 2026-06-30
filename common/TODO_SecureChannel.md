# TODO: Implementazione Secure Channel (TSS)

### Fase 1: Inizializzazione (Client -> Server)
- [ ] **[Network]** Inviare ogni pacchetto preceduto da un header standard o dalla lunghezza totale (4 byte, in Network Byte Order).
- [ ] **Client:** Generare la chiave pubblica effimera ECDH $Pub_{E,c}$ su curva P-256.
- [ ] **Client:** Generare un Nonce Casuale $N_c$ (16 byte generati tramite `RAND_bytes`).
- [ ] **Client:** Inviare **M1**: invio di $N_c$ e $Pub_{E,c}$ (in formato DER grezzo) in chiaro.

### Fase 2: Scambio e Autenticazione Server (Server -> Client)
- [ ] **Server:** Ricevere M1, estrarre e salvare in memoria $N_c$ e $Pub_{E,c}$.
- [ ] **Server:** Generare un nonce casuale $N_s$ (16 byte).
- [ ] **Server:** Generare la chiave pubblica effimera ECDH $Pub_{E,s}$ su curva P-256.
- [ ] **Server:** Calcolare il segreto condiviso utilizzando la propria chiave privata effimera e la $Pub_{E,c}$ del client.
- [ ] **Server:** Calcolare la firma digitale (ECDSA) con la chiave privata `server_privKc.pem` sul transcript: $T = (N_c \parallel N_s \parallel Pub_{E,c} \parallel Pub_{E,s})$.
- [ ] **Server:** Inviare **M2**: invio di $N_s$, $Pub_{E,s}$ e la **Firma Digitale ECDSA**.

### Fase 3: Derivazione delle Chiavi (Operazioni Locali & PFS)
- [ ] **Client:** Ricevere M2 ed estrarre $N_s$, $Pub_{E,s}$ e la firma.
- [ ] **Client:** Verificare la firma del server usando `server_pubKc.pem`. *(Se fallisce: abortire e chiudere socket).*
- [ ] **Client:** Calcolare il segreto condiviso.
- [ ] **Client & Server:** Utilizzare HKDF per derivare dal segreto condiviso due chiavi: `Client_Write_Key` e `Server_Write_Key`.
- [ ] **Client & Server: [PFS CLEANUP]** Distruggere le chiavi effimere (`EVP_PKEY_free`) e azzerare il segreto condiviso (`OPENSSL_cleanse`) dalla RAM.
- [ ] **Client & Server:** Inizializzare i Sequence Number a zero o uno (es. `Seq_C = 0`, `Seq_S = 0`).

### Fase 4: Autenticazione Utente & Key Confirmation (Client <-> Server)
- [ ] **Client:** Preparare il payload applicativo `(username, password)` (con padding per nascondere la lunghezza).
- [ ] **Client:** Cifrare il payload con AES-GCM utilizzando `Client_Write_Key` e `Seq_C` come AAD.
- [ ] **Client:** Inviare **M3**: struttura `[IV] [Tag] [AAD=Seq_C] [Payload Cifrato]`.
- [ ] **Client:** Azzerare la password in chiaro dalla memoria (`OPENSSL_cleanse`).
- [ ] **Server:** Ricevere M3. Decifrare e validare con AES-GCM (usando `Client_Write_Key` e `Seq_C` atteso). *(Se fallisce: chiudere la connessione).*
- [ ] **Server:** Verificare le credenziali estratte contro il database locale in memoria.
- [ ] **Server:** Azzerare la password in chiaro dalla memoria.
- [ ] **Server:** Preparare il payload con l'esito dell'autenticazione (`CMD_OK` o `CMD_ERROR`).
- [ ] **Server:** Cifrare l'esito con AES-GCM utilizzando `Server_Write_Key` e `Seq_S`.
- [ ] **Server:** Inviare **M4** (Risposta Autenticazione).
- [ ] **Client & Server:** Incrementare i rispettivi Sequence Number. Il canale sicuro è ora stabilito.