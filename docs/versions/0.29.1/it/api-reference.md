# Consultare il riferimento API

Le pagine dei pacchetti in questa sezione descrivono l'API pubblica
compilata della versione 0.29.1. Usale insieme alla guida relativa
all'attività. Le firme indicano i contratti disponibili. Le guide
spiegano l'ordine delle operazioni, l'autorità, le responsabilità e la
gestione degli errori.

## Trovare il pacchetto adatto

| Attività | Guida | Riferimento |
| --- | --- | --- |
| Avviare un host HTTP | [Prima API](/tasselli-dotnet/0.29.1/en/first-api) | [Kernel ASP.NET Core](/tasselli-dotnet/0.29.1/en/api.tasselli.kernel.aspnetcore), [OpenAPI](/tasselli-dotnet/0.29.1/en/api.tasselli.openapi) |
| Gestire sessioni browser e native | [Scegliere l'autenticazione](/tasselli-dotnet/0.29.1/en/authentication-paths) | [Autenticazione](/tasselli-dotnet/0.29.1/en/api.tasselli.authentication), [adattatore HTTP](/tasselli-dotnet/0.29.1/en/api.tasselli.authentication.aspnetcore) |
| Accedere tramite un provider | [Integrazione BFF](/tasselli-dotnet/0.29.1/en/bff-authentication) | [Adattatore OIDC](/tasselli-dotnet/0.29.1/en/api.tasselli.authentication.openidconnect) |
| Inviare posta con impostazioni a runtime | [Configurare la posta](/tasselli-dotnet/0.29.1/en/mail-setup) | [MailKit](/tasselli-dotnet/0.29.1/en/api.tasselli.mailing.mailkit), [Graph](/tasselli-dotnet/0.29.1/en/api.tasselli.mailing.microsoftgraph) |
| Configurare modello e factory di un modulo | [Comporre la persistenza](/tasselli-dotnet/0.29.1/en/module-persistence) | [Infrastructure](/tasselli-dotnet/0.29.1/en/api.tasselli.infrastructure) |
| Gestire impostazioni locali, fuso orario e JSON | [Presentazione](/tasselli-dotnet/0.29.1/en/presentation-localization) | [Kernel](/tasselli-dotnet/0.29.1/en/api.tasselli.kernel), [registrazione HTTP](/tasselli-dotnet/0.29.1/en/api.tasselli.kernel.aspnetcore) |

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
`/tasselli/releases/0.29.1/`. Contengono dati pubblici della
documentazione. L'autorizzazione dell'applicazione rimane separata.
Vedi [il contratto di esportazione](/tasselli-dotnet/0.29.1/en/documentation)
per schemi, hash e responsabilità del renderer.
