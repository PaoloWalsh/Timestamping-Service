# Riepilogo del Protocollo Custom di Timestamping

Questo documento riassume le fasi del protocollo personalizzato stabilito per il Timestamping Service (TSS), specificando come vengono gestite la sicurezza, l'integrità e la prevenzione degli attacchi di replay.

---

## 1. Fasi del Protocollo di Rete

L'handshake crittografico si svolge in due fasi principali, stabilendo un canale sicuro prima di procedere con l'autenticazione dell'utente e le richieste applicative.

### Fase 1: Inizializzazione (Client $\rightarrow$ Server)
Il client avvia la comunicazione generando i suoi parametri temporanei per lo scambio di chiavi e inviando i primi dati in chiaro.
* **Messaggio 1 (M1):** Il client invia un nonce casuale ($N_c$) e la sua chiave pubblica effimera ECDH ($Pub_{E,c}$).

### Fase 2: Scambio e Autenticazione Server (Server $\rightarrow$ Client)
Il server riceve i dati, genera i propri parametri temporanei, calcola il segreto condiviso, e dimostra la sua identità firmando il transcript dell'handshake.
* **Operazioni lato server:**
    * Genera un nonce casuale ($N_s$) e la sua chiave pubblica effimera ECDH ($Pub_{E,s}$).
    * Calcola il segreto condiviso utilizzando la chiave privata effimera del server e $Pub_{E,c}$.
    * Crea una firma digitale con la sua chiave privata a lungo termine `privKc` sul transcript completo dell'handshake: $T = (PubKc \parallel N_s \parallel Pub_{E,c} \parallel N_c)$. (Utilizzando X25519 e ECDSA).
* **Messaggio 2 (M2):** Il server invia in chiaro il suo nonce casuale ($N_s$), la sua chiave pubblica effimera ECDH ($Pub_{E,s}$) e la **firma digitale**.

### Fase 3: Derivazione delle Chiavi (Operazione Locale)
Non ci sono messaggi di rete. Entrambe le parti calcolano le chiavi simmetriche.
* **Operazioni lato client:**
    * Verifica la firma del server utilizzando la chiave pubblica `pubKc`. Se la verifica fallisce, disconnette immediatamente.
    * Calcola il segreto condiviso.
* **Operazioni su entrambe le parti:**
    * Utilizzano una funzione di derivazione della chiave (KDF, ad esempio HKDF con SHA-256) sul segreto condiviso per generare due chiavi simmetriche distinte: `Client_Write_Key` e `Server_Write_Key`.
    * Inizializzano un contatore incrementale (Sequence Number) a 1 per il traffico client e server.

### Fase 4: Autenticazione Utente (Client $\rightarrow$ Server)
Il canale ora è cifrato. Il client si autentica a livello applicativo. Questo ci permette anche di controllare la corretta generazione delle chiavi.
* **Messaggio 3 (M3):** Il client invia il pacchetto contenente `(username, password)`, cifrato con AES-GCM (AEAD) utilizzando la `Client_Write_Key` e il Sequence Number corrente come AAD (Additional Authenticated Data). Il pacchetto include il Tag di autenticazione generato da GCM.

---

## 2. Prevenzione del Replay Attack (No-Replay)

Per prevenire attacchi di replay, il protocollo implementa contatori di messaggi incrementali (Sequence Numbers) all'interno dei dati autenticati di AES-GCM.

* **Funzionamento:**
    1.  Ogni messaggio cifrato inviato (da client o server) include un Sequence Number incrementale.
    2.  Questo numero non è parte del payload cifrato, ma viene incluso nel calcolo del Tag di autenticazione GCM come *Additional Authenticated Data* (AAD).
    3.  Il ricevente mantiene il valore dell'ultimo Sequence Number ricevuto con successo.
    4.  Quando riceve un nuovo pacchetto, verifica:
        * Che il Tag GCM sia valido (integrità e non-malleabilità).
        * Che il Sequence Number sia **strettamente maggiore** dell'ultimo valore registrato.
    5.  Se entrambe le verifiche passano, il pacchetto viene accettato e il contatore locale viene aggiornato. Altrimenti, il pacchetto viene scartato e la connessione potrebbe essere terminata.

---

## 3. Gestione dei Volume di Timestamp e Pre-configurazione

Come stabilito, il server non gestisce la registrazione o l'acquisto a runtime.
* **Pre-configurazione:** Il server viene inizializzato con un file di stato (es. `users_db.txt`) che contiene l'elenco degli utenti registrati, i loro hash delle password e il volume iniziale di timestamp assegnato.
* **Scalabilità:** In un'implementazione reale, questa pre-configurazione avverrebbe su un database robusto, non in un semplice file di testo o in memoria. Tuttavia, per gli scopi del progetto, il file locale è sufficiente.