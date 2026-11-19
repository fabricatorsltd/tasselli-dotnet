# Consultare il riferimento API

Le pagine dei pacchetti in questa sezione descrivono l'API pubblica
compilata della versione 0.22.0. Usale insieme alla guida relativa
all'attività. Le firme indicano i contratti disponibili. Le guide
spiegano l'ordine delle operazioni, l'autorità, le responsabilità e la
gestione degli errori.

## Trovare il pacchetto adatto

| Attività | Guida | Riferimento |
| --- | --- | --- |
| Avviare un host HTTP | [Prima API](/dotnet-foundation/0.22.0/en/first-api) | [Kernel ASP.NET Core](/dotnet-foundation/0.22.0/en/api.fabricators.kernel.aspnetcore), [OpenAPI](/dotnet-foundation/0.22.0/en/api.fabricators.openapi) |
| Gestire sessioni browser e native | [Scegliere l'autenticazione](/dotnet-foundation/0.22.0/en/authentication-paths) | [Autenticazione](/dotnet-foundation/0.22.0/en/api.fabricators.authentication), [adattatore HTTP](/dotnet-foundation/0.22.0/en/api.fabricators.authentication.aspnetcore) |
| Accedere tramite un provider | [Integrazione BFF](/dotnet-foundation/0.22.0/en/bff-authentication) | [Adattatore OIDC](/dotnet-foundation/0.22.0/en/api.fabricators.authentication.openidconnect) |
| Inviare posta con impostazioni a runtime | [Configurare la posta](/dotnet-foundation/0.22.0/en/mail-setup) | [MailKit](/dotnet-foundation/0.22.0/en/api.fabricators.mailing.mailkit), [Graph](/dotnet-foundation/0.22.0/en/api.fabricators.mailing.microsoftgraph) |
| Configurare modello e factory di un modulo | [Comporre la persistenza](/dotnet-foundation/0.22.0/en/module-persistence) | [Infrastructure](/dotnet-foundation/0.22.0/en/api.fabricators.infrastructure) |
| Gestire impostazioni locali, fuso orario e JSON | [Presentazione](/dotnet-foundation/0.22.0/en/presentation-localization) | [Kernel](/dotnet-foundation/0.22.0/en/api.fabricators.kernel), [registrazione HTTP](/dotnet-foundation/0.22.0/en/api.fabricators.kernel.aspnetcore) |

## Leggere le informazioni generate

Ogni pagina di pacchetto elenca le categorie e le firme risolte dal
compilatore, i riepiloghi XML disponibili, le descrizioni dei
parametri e la documentazione dei valori restituiti. Una descrizione
vuota indica che manca un riepilogo scritto dagli autori. Il
generatore non deduce il comportamento. La presenza di un tipo
non implica che ogni flusso del prodotto che lo usa sia già
implementato.

I contratti per la lettura delle caselle, ad esempio, sono disponibili
senza la sincronizzazione della posta in arrivo. Anche gli errori di
conferma sono disponibili senza un endpoint generico per azioni
distruttive. Prima di usare un DTO, consulta la guida per verificare
la disponibilità e le responsabilità.

## Allineare le versioni

Finché la versione principale è zero, i pacchetti della famiglia
avanzano insieme. Mantieni riferimento, dipendenze NuGet e host
in esecuzione sulla release desiderata. Quando pubblichi una nuova
versione del portale, conserva le route precedenti. Un link a un
contratto precedente deve continuare ad aprire la versione che indica.

Il catalogo, il riferimento API, l'indice di ricerca e i download
JSON di esempio per la release sono disponibili in
`/foundation/releases/0.22.0/`. Contengono dati pubblici della
documentazione. L'autorizzazione dell'applicazione rimane separata.
Vedi [il contratto di esportazione](/dotnet-foundation/0.22.0/en/documentation)
per schemi, hash e responsabilità del renderer.
