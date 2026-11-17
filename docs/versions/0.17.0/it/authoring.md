# Applicare le stesse regole a ogni app

Sia i pacchetti Fabricators sia le integrazioni di terze parti richiedono
sorgenti leggibili, dipendenze esplicite e verifiche riproducibili.

## Struttura dei sorgenti

Disponi prima campi e proprietà, poi costruttori, membri che espongono
comportamenti, metodi di supporto privati e infine tipi annidati. Separa i
membri con righe vuote. Cerca di restare entro 80 colonne e dividi condizioni,
elenchi di argomenti e inizializzatori di oggetti lunghi per mantenere il
codice leggibile.

Fabricators.Authoring fornisce il profilo StyleCop selezionato e i template
del formatter da copiare. Fabricators.Authoring.Tool verifica con Roslyn la
struttura dei sorgenti. Gli strumenti usano l'SDK .NET. Per le verifiche sono
disponibili comandi cmd per Windows e script shell per Linux e macOS, senza
dipendere da Python o Node.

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

La versione 0.7.0 controlla anche gli import inutilizzati nell'intera
soluzione e nel runner della build con IDE0005 a livello informativo. Usa la
modalità di formattazione per rimuoverli e quella di verifica ordinaria per
rilevare le regressioni. Il runner abilita l'analisi della documentazione
solo per questo controllo Roslyn, come richiesto da IDE0005. Nelle build di
produzione rimangono valide le regole esistenti sui commenti XML e sugli
avvisi di documentazione mancante. Un consumer indipendente con installato
il pacchetto di authoring deve rifiutare una fixture con una direttiva using
inutilizzata.

La documentazione fa parte del contratto. Aggiungi una guida orientata a un
obiettivo, i prerequisiti, la configurazione, il risultato atteso, i casi
significativi di errore e ripristino e i collegamenti all'API effettiva.
Indica per ogni esempio il livello di verifica raggiunto.

Prosegui con le
[regole per contribuire alla documentazione](/dotnet-foundation/0.17.0/en/documentation).
