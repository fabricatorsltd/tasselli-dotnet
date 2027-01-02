# Applicare le stesse regole a ogni app

Sia i pacchetti Tasselli sia le integrazioni di terze parti richiedono
sorgenti leggibili, dipendenze esplicite e verifiche riproducibili.

## Struttura dei sorgenti

Disponi prima campi e proprietà, poi costruttori, membri che espongono
comportamenti, metodi di supporto privati e infine tipi annidati. Separa i
membri con righe vuote. Cerca di restare entro 80 colonne e dividi condizioni,
elenchi di argomenti e inizializzatori di oggetti lunghi per mantenere il
codice leggibile.

Tasselli.Authoring fornisce il profilo StyleCop selezionato e i template
del formatter da copiare. Tasselli.Authoring.Tool verifica con Roslyn la
struttura dei sorgenti. Gli strumenti usano l'SDK .NET. Per le verifiche sono
disponibili comandi cmd per Windows e script shell per Linux e macOS, senza
dipendere da Python o Node.

## Record sottoposti ad audit

`Tasselli.Authoring` include l'analizzatore `TAS0101`. Segnala
`ExecuteUpdate`, `ExecuteUpdateAsync`, `ExecuteDelete` ed
`ExecuteDeleteAsync` su insiemi di tipi marcati `[AuditedRecord]`, perché
queste scritture saltano il change tracker e non producono una voce di audit.
L'analizzatore si carica solo nel compilatore. Vedi [le scritture in blocco](/tasselli-dotnet/0.41.0/en/audit-trail#what-is-not-captured)
per registrare la modifica in altro modo.

## Integrazione esplicita

Dichiara le dipendenze approvate da pacchetti e assembly. Limita la ricerca
delle implementazioni agli assembly autorizzati. La registrazione dei
validatori usa gli assembly scelti dall'host. La responsabilità per gli
invarianti di dominio e i vincoli transazionali resta a chi ne è titolare.

## Verificare un contributo

Esegui il ripristino con lock, la formattazione, gli analizzatori, i controlli
sull'ordine dei membri, la build Release e i test. Crea il pacchetto e usalo
dall'esterno del checkout per individuare file mancanti o dipendenze
inaspettate che possono sfuggire ai test con riferimenti diretti ai progetti.

La verifica controlla anche gli import inutilizzati nell'intera
soluzione e nel runner della build con IDE0005 a livello informativo. Usa la
modalità di formattazione per rimuoverli e quella di verifica ordinaria per
rilevare le regressioni. IDE0005 richiede l'analisi della documentazione, quindi
il runner la abilita per i progetti che non la hanno. I progetti di libreria in
`src/` scrivono sempre il proprio file di documentazione XML, che viene distribuito
nel pacchetto: un membro pubblico senza commento è ammesso (CS1591 è disattivato),
mentre un commento malformato fa fallire la build. Un consumer indipendente con installato
il pacchetto di authoring deve rifiutare una fixture con una direttiva using
inutilizzata.

La documentazione fa parte del contratto. Aggiungi una guida orientata a un
obiettivo, i prerequisiti, la configurazione, il risultato atteso, i casi
significativi di errore e ripristino e i collegamenti all'API effettiva.
Indica per ogni esempio il livello di verifica raggiunto.

Prosegui con le
[regole per contribuire alla documentazione](/tasselli-dotnet/0.41.0/en/documentation).
