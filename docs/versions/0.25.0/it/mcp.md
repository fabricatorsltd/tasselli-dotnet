# Esporre funzionalità tramite MCP

Mantieni la documentazione per gli sviluppatori e le operazioni applicative
su server separati, con identità, confini di fiducia e policy di accesso ai
dati distinti.

## Server di documentazione per sviluppatori

Fabricators.DeveloperMcp è uno strumento .NET di sola lettura che comunica via
stdio. Espone un catalogo di documentazione incorporato e sottoposto a
revisione. L'accesso è limitato a quel catalogo e preclude l'ispezione di file
locali arbitrari, il recupero dei segreti a runtime e le operazioni sui dati
dei clienti example product. Il catalogo incorporato esistente rimane in uso in attesa
dell'integrazione del nuovo bundle completo.

## Server applicativo

Fabricators.Mcp usa l'SDK MCP ufficiale. I contributi tipizzati dichiarano i
descrittori delle funzionalità e i contratti di esecuzione. La scoperta
progressiva e l'inoltro delle chiamate mantengono ridotto il numero di
strumenti esposti. Individua le funzionalità pertinenti, poi invocane una con
argomenti espliciti e tipizzati. Limita i risultati della scoperta ed evita di
caricare nel contesto del client tutti gli schemi delle app all'avvio.

Il prodotto deve associare l'identità del chiamante e autorizzare l'uso dello
strumento. Ricontrolla i diritti al momento dell'invocazione, inclusi
l'attivazione dell'app, le licenze, l'ambito tenant e azienda, le quote, il
livello di garanzia richiesto e le approvazioni. Le funzionalità individuate
durante la scoperta richiedono comunque autorizzazione.

## Trasporto

Fabricators.Mcp.AspNetCore espone Streamable HTTP autenticato e senza stato.
Configura l'autenticazione e le policy dell'host prima di mappare il
trasporto. Verifica esplicitamente l'attendibilità di un connettore prima di
assimilarlo a un'app nativa. Il possesso di un token OAuth è insufficiente.

## Contratto per i contributi

Le app Fabricators e le app di terze parti seguono le stesse regole. Mantieni
stabili gli ID degli strumenti e usa uno spazio dei nomi per editore e app.
Convalida l'input e applica limiti, restituisci errori sicuri e registra le
operazioni rilevanti nel confine transazionale che ne è responsabile.

Approfondisci con le [interfacce MCP](/dotnet-foundation/0.25.0/en/api.fabricators.mcp.contracts),
l'[API del dispatcher](/dotnet-foundation/0.25.0/en/api.fabricators.mcp)
e i [requisiti di autenticazione forte](/dotnet-foundation/0.25.0/en/strong-authentication).
