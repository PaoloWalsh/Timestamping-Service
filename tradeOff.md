# Analisi dei Trade-off Crittografici: Scelte Architetturali

Nella progettazione del Timestamping Service (TSS), ogni decisione crittografica ha comportato il bilanciamento tra sicurezza, performance e complessità implementativa. Questo documento analizza le alternative scartate e giustifica le scelte definitive per le firme digitali e il canale sicuro.

---

## 1. Firme Digitali: Curve Ellittiche (ECC) vs RSA

Per la firma dei token di timestamp e dei parametri di handshake, la scelta si è ridotta a due standard: **ECDSA** (basato su Curve Ellittiche, es. P-256) e **RSA-PSS**.

| Caratteristica | ECC (ECDSA) | RSA | Impatto sul Progetto |
| :--- | :--- | :--- | :--- |
| **Dimensione Chiavi (Banda)** | **Vantaggio ECC:** ~256 bit | Svantaggio RSA: ~3072 bit | *Scelta ECC.* Riduce drasticamente il payload dei messaggi di rete (es. il certificato/chiave scambiato in fase di handshake), evitando la frammentazione dei pacchetti TCP e minimizzando l'uso dei buffer. |
| **Velocità di Firma (Server)** | **Vantaggio ECC:** Molto veloce | Svantaggio RSA: Lenta | *Scelta ECC.* Il server (TSS) è il potenziale collo di bottiglia del sistema, dovendo gestire richieste multiple. ECDSA permette al server di firmare i timestamp e i *transcript* di sessione con un overhead CPU minimo. |
| **Velocità di Verifica (Client)**| Svantaggio ECC: Complessa | **Vantaggio RSA:** Molto veloce | *Accettabile.* Sebbene RSA sia superiore in fase di verifica (sfruttando un esponente pubblico piccolo come $e=65537$), abbiamo preferito penalizzare leggermente le prestazioni del singolo client per garantire la massima scalabilità del server. |
| **Generazione Chiavi** | **Vantaggio ECC:** Veloce | Svantaggio RSA: Computazionalmente pesante | *Scelta ECC.* La generazione quasi istantanea di chiavi ECC si sposa perfettamente con i requisiti di una Perfect Forward Secrecy, dove le coppie effimere vengono generate e distrutte continuamente. |

**Conclusione:** Le Curve Ellittiche (ECC) sono state selezionate come standard per tutte le firme del progetto, offrendo il livello di sicurezza richiesto (128-bit) con un impatto minimo su banda e CPU lato server.

---

## 2. Cifratura e Autenticazione: AES-GCM vs AES-CBC + HMAC

Per garantire confidenzialità, integrità e non-malleabilità al canale sicuro, le due alternative principali erano un cifrario autenticato (AEAD) come **AES-GCM** o il paradigma *Encrypt-then-MAC* basato su **AES-CBC e HMAC**.

| Caratteristica | AES-GCM (Scelta) | AES-CBC + HMAC (Scartata) | Impatto sul Progetto |
| :--- | :--- | :--- | :--- |
| **Integrità Strutturale** | **Vantaggio GCM:** Nativo (AEAD) | Svantaggio CBC: Da implementare a mano | *Scelta GCM.* Combina cifratura e calcolo del Tag di autenticazione in un'unica operazione matematica nativa, riducendo la complessità del codice e i potenziali bug di implementazione. |
| **Resistenza ai Padding Oracle** | **Vantaggio GCM:** Immune (Nessun padding) | Svantaggio CBC: Estremamente vulnerabile | *Scelta GCM.* AES-CBC richiede il padding manuale dei blocchi di memoria. Questo espone storicamente i protocolli custom ad attacchi fatali (come Vaudenay o Lucky13) in cui l'attaccante deduce il plaintext analizzando gli errori di padding del server. GCM, lavorando come cifrario a flusso, non usa padding ed elimina questa classe di attacchi alla radice. |
| **Fragilità del Nonce** | Svantaggio GCM: Critica in caso di riutilizzo | **Vantaggio CBC:** Più tollerante | *Mitigato.* GCM è matematicamente fragile: se si usa lo stesso Nonce/IV per due messaggi con la stessa chiave, l'autenticazione è compromessa in modo irreversibile. Abbiamo accettato questo rischio mitigandolo con una rigorosa implementazione software di *Sequence Numbers* strettamente incrementali per ogni sessione. |
| **Performance (Hardware)** | **Vantaggio GCM:** Accelerazione AES-NI | Svantaggio CBC: Due passate computazionali | *Scelta GCM.* Sfruttando le istruzioni hardware delle CPU moderne, GCM risulta significativamente più veloce del paradigma Encrypt-then-MAC, in quanto esegue un solo calcolo invece di due (Cifratura + Hashing). |

**Conclusione:** **AES-256-GCM** è stato selezionato in linea con i moderni standard crittografici (es. TLS 1.3). Elimina le vulnerabilità legate al padding e fornisce garanzie AEAD (Authenticated Encryption with Associated Data) ottimali per l'inclusione dei contatori anti-replay.