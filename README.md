# django-healthcare-access

Controllo degli accessi per applicazioni Django che trattano dati sanitari: autorizzazione per ruolo e per singolo record, protezione dal brute-force, timeout di sessione lato server, audit trail, cifratura dei campi con rotazione delle chiavi e registro dei consensi.

> Il codice nasce da un modulo che ho scritto per un gestionale di prenotazioni in ambito sanitario (multi-sede, con pazienti, terapisti, medici e segreteria). L'ho estratto, reso indipendente dal progetto e riscritto correggendo i punti deboli che avevo trovato rivedendolo. Il repository non contiene codice, nomi o dati di quel progetto: centri, utenti e pazienti dei test sono inventati.

## Cosa contiene

| Modulo | Cosa fa |
|---|---|
| `policy` | Regole *(ruolo, azione) → insieme di record ammessi*. Una sola regola alimenta sia il filtro delle liste sia il controllo sul singolo oggetto. Tutto ciò che non è dichiarato è negato. |
| `drf` | Permission e mixin per Django REST framework: 404 fuori perimetro, 403 se il record è visibile ma l'azione no, `@action` non mappate negate. |
| `backends` + `lockout` | Backend di autenticazione con blocco per (utente, IP), soglia per account e per IP, tempi uniformi su ogni tipo di errore. |
| `sessions` | Middleware con timeout di inattività e timeout assoluto, imposti dal server. |
| `audit` | Registro append-only degli eventi di sicurezza: chi, cosa, su quale risorsa, quando, da dove, con che esito. |
| `encryption` | `EncryptedTextField` con AES-256-GCM, identificativo della chiave in ogni valore e comando di rotazione. |
| `consent` | Storico dei consensi (art. 7 GDPR) e report per la richiesta di accesso dell'interessato (art. 15). |

## Uso

```python
# settings.py
INSTALLED_APPS += ["rest_framework", "healthcare_access"]
AUTHENTICATION_BACKENDS = ["healthcare_access.backends.LockoutModelBackend"]
MIDDLEWARE += ["healthcare_access.sessions.SessionTimeoutMiddleware"]   # dopo AuthenticationMiddleware
HEALTHCARE_ACCESS = {
    "FIELD_ENCRYPTION_KEYS": [env("FIELD_KEY_2026"), env("FIELD_KEY_2025")],  # la prima cifra, tutte decifrano
    "TRUSTED_PROXY_COUNT": 1,                    # un reverse proxy davanti a Django
    "SESSION_IDLE_TIMEOUT": 15 * 60,
    "SESSION_ABSOLUTE_TIMEOUT": 8 * 60 * 60,
}
```

Le regole di accesso si leggono in un posto solo:

```python
from django.db.models import Q
from healthcare_access.drf import PolicyViewSetMixin
from healthcare_access.policy import ADD, CHANGE, VIEW, AccessPolicy, both, same_value

in_my_centre = same_value("centre", "centre_id")     # nega se l'utente non ha una sede

class PatientPolicy(AccessPolicy):
    model = Patient
    audit_reads = True                               # ogni lettura del dettaglio finisce nell'audit
    rules = {
        "PATIENT":   {VIEW: lambda u: Q(user=u)},
        "THERAPIST": {VIEW: both(in_my_centre, lambda u: Q(appointments__therapist=u))},
        "DOCTOR":    {VIEW: in_my_centre, CHANGE: in_my_centre},
        "STAFF":     {VIEW: in_my_centre, ADD: in_my_centre, CHANGE: in_my_centre},
        # ADMIN assente: gestisce gli account, non legge le cartelle
    }

class PatientViewSet(PolicyViewSetMixin, viewsets.ModelViewSet):
    access_policy = PatientPolicy()
    queryset = Patient.objects.all()
    policy_actions = {"history": VIEW}               # ogni @action va mappata, altrimenti è negata
```

Fuori da DRF: `PatientPolicy().filter(qs, request.user)` per le liste, `PatientPolicy().get_object(request.user, "change", pk=pk, request=request)` per il dettaglio.

Il progetto in [`example/`](example/) (una clinica con due sedi) mostra tutto insieme; la matrice dei permessi è in [`example/clinic/policies.py`](example/clinic/policies.py).

Altre operazioni:

```bash
python -c "from healthcare_access.encryption import generate_key; print(generate_key())"   # nuova chiave
python manage.py rotate_field_keys --dry-run      # quanti valori sono ancora su chiavi vecchie
python manage.py rotate_field_keys                # ricifra con la chiave primaria
```

```python
consent.grant(user, "HEALTH_DATA", "2026-01", source=Source.PAPER, recorded_by=operatore, evidence_ref="MOD-123")
consent.has_consent(user, "HEALTH_DATA", "2026-01")          # False se manca, revocato o su una versione vecchia
consent.subject_access_report(user, records=[user.patient_profile])   # consensi + chi ha letto la cartella
```

## Scelte di sicurezza

| Rischio | Contromisura |
|---|---|
| Lista e dettaglio con regole diverse (si vede per id ciò che non compare in elenco) | una sola regola per (ruolo, azione): il controllo sul singolo oggetto è `scope.filter(pk=obj.pk).exists()`; un test confronta le due strade per ogni utente, azione e record |
| Ruolo, azione o endpoint dimenticati | negazione di default: ruolo sconosciuto, azione non dichiarata, utente inattivo, `@action` non mappata → nessun accesso |
| Operatore senza sede che vede tutti i record "senza sede" (`filter(centre=None)`) | `same_value` nega quando l'attributo dell'utente è vuoto |
| IDOR via id nell'URL | queryset filtrato prima del lookup: fuori perimetro è 404, non 403, quindi non si può sondare l'esistenza di un record; un ruolo senza alcuna regola riceve 403 per qualunque id, esistente o no |
| IDOR via chiave esterna nel body (prenotare per il paziente di un'altra sede) | i campi relazionali accettano solo record visibili all'utente; la sede viene dall'account, mai dalla richiesta |
| Brute-force e credential stuffing | blocco per (utente, IP) dopo N errori; soglia per IP su tutti gli utenti (password spraying) |
| Lockout usato come DoS contro un utente | il blocco è per coppia (utente, IP); oltre la soglia per account possono ancora provare solo gli IP da cui l'utente è già entrato |
| IP falsificato con `X-Forwarded-For` per azzerare i contatori | l'header è usato solo per il numero di proxy fidati configurato, leggendolo da destra |
| User enumeration | stessa risposta e stesso costo (un hash) per utente inesistente, password errata, account disattivato, account senza password, tentativo bloccato; gli utenti inesistenti si bloccano come quelli reali |
| Sessione rubata tenuta viva | timeout di inattività e assoluto lato server; il polling dello stato non conta come attività; logout solo via POST |
| Session fixation | al login la chiave di sessione cambia (test con un cookie imposto dall'attaccante) e Django ruota il token CSRF |
| Dati personali o credenziali nei log | nessuna password o username nei log: l'identificativo dei login falliti è salvato come pseudonimo HMAC con chiave; caratteri di controllo rimossi (niente righe di log contraffatte) |
| Audit cancellabile o modificabile | modello append-only (`save`/`update`/`delete` rifiutati); l'attore è un id e non una FK, quindi non sparisce a cascata; la sola cancellazione ammessa è la retention, che a sua volta è registrata |
| Furto del database | campi cifrati con AES-256-GCM, nonce casuale; il valore indica la chiave che lo decifra |
| Valore cifrato copiato in un'altra colonna | la colonna (`app.modello.campo`) è dato associato GCM: altrove non si decifra |
| Errori di decifratura nascosti | sempre un'eccezione: mai `None` (che al salvataggio successivo cancellerebbe il dato) né il testo cifrato |
| Ricerca su un campo cifrato che non trova mai nulla | i lookup diversi da `isnull` sono rifiutati con errore esplicito |
| Consenso presunto | senza un evento registrato la risposta è "no"; la revoca è una chiamata come il consenso; una nuova versione dell'informativa richiede un nuovo consenso; lo storico non si cancella con l'utente |

## Limiti noti

- **Cache condivisa obbligatoria in produzione.** I contatori del lockout stanno nella cache di Django: con più processi serve Redis o Memcached, la `LocMemCache` dei test vale per un solo processo.
- **Append-only applicativo.** Protegge da bug e codice distratto, non da chi ha accesso diretto al database: per quello servono permessi SQL di sola INSERT/SELECT o l'invio degli eventi a un archivio WORM/SIEM.
- **Cifratura legata alla colonna, non alla riga.** Un valore spostato su un'altra riga della stessa colonna si decifra (c'è un test che lo documenta): il pk non esiste ancora al momento dell'insert.
- **Timeout solo per l'autenticazione a sessione.** Le API con token gestiscono la scadenza nel token.
- **Il consenso non è verificato automaticamente dalle policy**: `has_consent` va usato dove serve (ad esempio nelle regole di chi può aprire il dossier).
- Non ci sono MFA né accesso d'emergenza (*break-glass*): sono fuori dallo scopo di questo pacchetto.

## Test

```bash
python -m venv .venv && . .venv/bin/activate
pip install -e ".[test]"
pytest
ruff check .
```

129 test su SQLite in memoria: matrice dei permessi per ogni ruolo, coerenza lista/dettaglio, IDOR via URL e via payload, lockout (coppia, account, IP, cooloff, `X-Forwarded-For` falsificato), enumerazione (risposte identiche e numero di hash per ogni ramo), timeout di sessione con orologio simulato, contenuto e immutabilità dell'audit, cifratura (manomissione, colonna sbagliata, chiave mancante, rotazione), consensi e report per l'interessato.

## Struttura

```
src/healthcare_access/
  policy.py        regole (ruolo, azione) → scope, filtro liste e controllo oggetti
  drf.py           PolicyPermission e PolicyViewSetMixin
  backends.py      LockoutModelBackend
  lockout.py       contatori (utente, IP) / account / IP
  net.py           IP del client dietro reverse proxy
  sessions.py      timeout di inattività e assoluto
  views.py         login, logout, stato e rinnovo della sessione (JSON)
  audit.py         registrazione eventi e hook sui segnali di login/logout
  encryption.py    EncryptedTextField, KeyRing, rotazione
  consent.py       consensi e report per l'interessato
  models.py        AuditEvent, ConsentEvent (append-only)
  checks.py        system check su chiavi e ordine dei middleware
  static/healthcare_access/session-timeout.js   avviso di scadenza lato browser
example/           progetto Django usato dai test (clinica con due sedi)
tests/
```

## Licenza

MIT
