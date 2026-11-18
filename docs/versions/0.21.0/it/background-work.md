# Pianificare attività e inviare posta in modo affidabile

Foundation fornisce adattatori per il calcolo, il rendering e il trasporto.
Esecuzione persistente, policy di ritentativo e ricorrenze di dominio spettano
al prodotto.

## Calcolare un'occorrenza

CronScheduleCalculator.Next accetta un'espressione cron a cinque campi, un
fuso orario di sistema esplicito e un istante di riferimento UTC. Restituisce
in UTC la prima occorrenza strettamente successiva a quell'istante. Nel
contratto di pianificazione del prodotto definisci come gestire l'ora legale,
gli aggiornamenti dei dati sui fusi orari e le ricorrenze a fine mese.

Le settimane e i mesi alterni e l'anticipo per generare le bozze di fattura
sono regole di dominio. Per mantenere la ricorrenza delle fatture ed evitare
bozze duplicate servono meccanismi oltre al timer cron.

## Salvare prima di inviare

Scrivi la modifica di dominio e un record nell'outbox nella stessa transazione
del database. Un worker persistente acquisisce un lease sull'occorrenza,
ricontrolla i permessi correnti relativi ad app, licenza e workload, prepara
il contenuto e invia il messaggio. Salva l'esito e riprova in caso di errori
transitori secondo una policy esplicita. Chiudi la transazione del database di
dominio prima di effettuare l'invio SMTP.

## Eseguire il rendering di template revisionati

ITemplateRenderer accetta sorgenti Scriban revisionati e dati JSON. Le
variabili sconosciute generano un errore, le stringhe in modalità HTML sono
sottoposte a escape e si applicano limiti di output ed esecuzione. I template
non possono accedere a servizi CLR arbitrari o includere file locali. L'HTML
revisionato rimane contenuto attendibile. Per template non attendibili serve
un ambiente isolato adatto.

## Interpretare il successo SMTP

IMailTransport.SubmitAsync indica che il server SMTP ha accettato il messaggio.
La consegna nella casella del destinatario è un passaggio successivo. STARTTLS
è obbligatorio per impostazione predefinita. Il TLS implicito va configurato
esplicitamente. L'invio in chiaro a un relay attendibile identificato per nome
e la convalida meno restrittiva dei certificati richiedono policy esplicite
distinte per ogni connessione. Entrambe richiedono una scelta deliberata.
Mantieni la convalida rigorosa per le normali connessioni ai provider.
Consulta la
[policy di attendibilità e certificati SMTP](/dotnet-foundation/0.21.0/en/connected-mail#smtp-certificate-policy)
e la [configurazione a runtime](/dotnet-foundation/0.21.0/en/secret-protection).

Usa un MessageId stabile per la tracciabilità. Per promettere una consegna
exactly-once servono garanzie aggiuntive. Una disconnessione dopo l'accettazione
da parte del server produce un esito incerto. Il worker deve registrare
questa incertezza.

Per una configurazione completa, segui la guida
[Posta con SMTP o Graph](/dotnet-foundation/0.21.0/en/mail-setup).

Approfondisci con l'[API di Cronos](/dotnet-foundation/0.21.0/en/api.fabricators.scheduling.cronos),
l'[API di MailKit](/dotnet-foundation/0.21.0/en/api.fabricators.mailing.mailkit)
e l'[API dei template](/dotnet-foundation/0.21.0/en/api.fabricators.templating.scriban).
