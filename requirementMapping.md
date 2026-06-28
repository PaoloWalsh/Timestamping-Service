# Mappatura dei Requisiti di Sicurezza (TSS)

Questo documento illustra come i requisiti di sicurezza formali richiesti dalle specifiche del Timestamping Service (TSS) sono stati soddisfatti tramite le scelte architetturali e crittografiche implementate nel protocollo custom in C++/OpenSSL.

---

## 1. Requisiti del Canale Sicuro

| Requisito Specifico | Meccanismo Implementato | Giustificazione Architetturale |
| :--- | :--- | :--- |
| **Perfect Forward Secrecy (PFS)** | Scambio chiavi **ECDHE** (es. curva X25519) | La chiave a lungo termine del server (`privKc`) non viene mai usata per cifrare il traffico, ma solo per firmare parametri effimeri generati per la singola sessione. La compromissione futura di `privKc` non permetterà di decifrare le sessioni passate. |
| **Integrità** | **AES-256-GCM** (Cifrario AEAD) | L'algoritmo GCM calcola un *Authentication Tag* su ogni pacchetto. Qualsiasi alterazione del ciphertext in transito invalida matematicamente il tag, portando allo scarto immediato del messaggio. |
| **Non-Malleabilità** | **AES-256-GCM** (Cifrario AEAD) | Proprietà intrinseca dei cifrari autenticati: è computazionalmente impossibile per un attaccante modificare il testo cifrato in modo tale da produrre un testo in chiaro alterato ma logicamente valido senza conoscere la chiave simmetrica. |
| **No-Replay (Resistenza ai Replay Attack)** | **Sequence Numbers** (Contatori) integrati come AAD | Ogni messaggio include un contatore strettamente incrementale, inserito negli *Additional Authenticated Data* (AAD) di AES-GCM. Pacchetti ritrasmessi da un attaccante avranno un contatore obsoleto e verranno rifiutati. |

---

## 2. Requisiti di Autenticazione

| Requisito Specifico | Meccanismo Implementato | Giustificazione Architetturale |
| :--- | :--- | :--- |
| **Autenticazione del Server** | Firma ECDSA/RSA sul *Transcript* di Handshake | Il server dimostra la propria identità firmando con `privKc` l'intero storico dell'handshake (`PubKc || Nonce_S || Pub_E,c || Nonce_C`). Il client verifica questa firma utilizzando `pubKc` prima di stabilire il canale. |
| **Autenticazione del Client** | Trasmissione credenziali su canale cifrato | Una volta che la PFS e l'AEAD sono attivi, il client invia in sicurezza la coppia `(username, password)`. Il server calcola l'hash della password (es. tramite Argon2 o SHA-256 saltato) e lo confronta con il proprio database locale. |
| **Derivazione Indipendente delle Chiavi** | **HKDF** (HMAC-based Key Derivation Function) | Dal segreto condiviso generato da ECDHE vengono derivate due chiavi simmetriche distinte (`Client_Write_Key` e `Server_Write_Key`), prevenendo alla radice gli attacchi di riflessione (Reflection Attacks). |

---

## 3. Conformità della Logica Applicativa e di Stato

Il nostro TSS adotta specifiche implementative che lo differenziano volutamente da altre tipologie di servizi crittografici (come i Digital Signature Server general purpose), al fine di rispettare strettamente le direttive del progetto:

* **Separazione dei Ruoli Crittografici (Due Coppie di Chiavi):** A differenza di server con architetture più semplici, il TSS mantiene una rigorosa separazione dei ruoli. La coppia `(pubKc, privKc)` è delegata esclusivamente al setup del Secure Channel (autenticazione server nell'handshake), mentre la coppia `(pubKts, privKts)` viene utilizzata a livello applicativo solo ed esclusivamente per apporre la firma digitale al token `<hash, time>`.
* **Protezione delle Credenziali Utente in RAM:** Essendo un servizio di Timestamping in cui l'utente invia un hash locale (senza delegare al server la gestione delle proprie chiavi private), il server TSS non ha alcuna necessità di mantenere la password in chiaro dell'utente in memoria. Una volta effettuata la validazione iniziale contro l'hash salvato nel database, la stringa della password viene immediatamente distrutta (es. tramite `OPENSSL_cleanse`), riducendo drasticamente la superficie di attacco in caso di memory leak.
* **Pre-configurazione e Assenza di Registrazione a Runtime:** Il requisito formale di assumere che gli utenti abbiano "già registrato e pagato la tariffa" è implementato tramite un database statico (es. file di configurazione in memoria caricato all'avvio) contenente l'associazione immutabile tra identità utente, credenziali hashate e volume di timestamp prepagati. Non sono esposte interfacce per la registrazione di nuovi utenti, eliminando un intero vettore di attacco a livello applicativo.