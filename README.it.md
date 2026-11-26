# Tasselli

Componenti .NET riutilizzabili per backend applicativi (tassel.li).

[English](README.md)

Tasselli permette di costruire API e worker a partire da piccoli pacchetti NuGet.
Parti dalle primitive comuni o dai contratti indipendenti dai provider, poi aggiungi
gli adattatori che ti servono. La tua applicazione gestisce il dominio, le policy,
le migrazioni del database e il deploy.

## Pacchetti

| Area | Pacchetti e funzionalità |
| --- | --- |
| Base | `Tasselli.Kernel` per risultati ed errori, `Tasselli.Application` per i contratti applicativi |
| Web e persistenza | `Tasselli.Kernel.AspNetCore` per endpoint e integrazione HTTP, `Tasselli.Infrastructure` per la persistenza con EF Core |
| Identità e sicurezza | `Tasselli.Authentication`, `Tasselli.Security.DataProtection`, `Tasselli.Auditing` e `Tasselli.Detection` |
| Integrazioni e strumenti | Cache, posta, template, osservabilità, tempo reale, pianificazione, validazione, OpenAPI, MCP e strumenti per la documentazione |

Per il catalogo completo consulta la [guida ai pacchetti](docs/translations/it/packages.md).

## Avvio rapido

Con l'SDK .NET e l'origine predefinita nuget.org, crea un'applicazione console e aggiungi il kernel:

```sh
dotnet new console -n TasselliQuickstart
cd TasselliQuickstart
dotnet add package Tasselli.Kernel
```

Sostituisci il contenuto di `Program.cs` con il seguente codice, poi esegui `dotnet run`:

```csharp
using Tasselli.Kernel.Common;

var result = Result.Success("Hello from Tasselli");
Console.WriteLine(result.Value);
```

## Compatibilità

Tasselli usa .NET 10 come target. Il kernel non richiede un database. Il supporto EF Core
per PostgreSQL, SQL Server e SQLite varia secondo il modulo. Consulta la
[tabella di compatibilità dei provider](docs/engineering/persistence-rules.md) prima di scegliere uno store.

## Documentazione

- [Portale della documentazione](https://docs.fabricators.dev/)
- [Guida introduttiva e origini dei pacchetti](docs/translations/it/getting-started.md)
- [Crea la tua prima API](docs/content/first-api.md)
- [Guide nel repository](docs/content/overview.md) e [stato delle funzionalità](docs/feature-status.md)
- [Note di rilascio e di aggiornamento](docs/translations/it/CHANGELOG.md)

## Contribuire

Consulta [CONTRIBUTING.md](CONTRIBUTING.md) per proporre e verificare una modifica.

### Build

Usa l'SDK indicato in [global.json](global.json). Esegui `./scripts/verify.sh` su Linux o macOS,
oppure `scripts\verify.cmd` su Windows. La verifica comprende formattazione, compilazione, test,
pacchetti, applicazioni di esempio indipendenti ed esportazione della documentazione.
La [CI](.github/workflows/ci.yaml) esegue l'esportazione completa e i controlli di determinismo
su macOS e mantiene i test della documentazione e l'avvio degli strumenti su Linux e Windows.

## Sicurezza

Segnala le vulnerabilità in privato a [support@tassel.li](mailto:support@tassel.li). Vedi [SECURITY.md](SECURITY.md) per le versioni supportate e cosa includere.

## Licenza

[Mozilla Public License 2.0 (MPL-2.0)](LICENSE).
