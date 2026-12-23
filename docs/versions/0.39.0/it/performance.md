# Prestazioni misurate

Questa pagina mostra quanto costano l'accesso e le richieste di sessione su una
macchina, e come la 0.38.0 si confronta con la 0.37.0. Usala per un primo
dimensionamento, poi misura il tuo host: la ricerca dei tuoi account, i tuoi
ruoli e il tuo database non sono in questi numeri.

## Che cosa è stato misurato

| Parte | Valore |
| --- | --- |
| Host e database | Un Mac mini con Apple M4, 10 core e 24 GB |
| Database | PostgreSQL 15 in un container sulla stessa macchina, con 6 core |
| Runtime | .NET 10.0.15, server GC |
| Carico | Una seconda macchina su rete cablata, con un numero costante di richieste al secondo |
| Versioni | 0.37.0 da nuget.org, e il codice della 0.38.0 prima del rilascio, commit `7a67fca3` |
| Data | 21 e 22 dicembre 2026 |

Il rilascio contiene modifiche successive non misurate: un accesso con la sola
password invia tre comandi in meno e su PostgreSQL usa per un momento una
seconda connessione del pool, e i pacchetti .NET sono alla 10.0.16.

- La latenza parte dal momento in cui la richiesta doveva partire, quindi
  comprende l'attesa in coda.
- Ogni prova dura 60 secondi. Sono state misurate due applicazioni: una con
  solo accesso e sessioni, e una che aggiunge reset della password, link via email
  e avvisi. Dove le due differiscono, la tabella riporta l'intervallo.
- Fino a 100 richieste al secondo per l'accesso e 3.000 per la sessione, ogni
  applicazione ha 5 prove e i valori sono mediane. Alcuni intervalli comprendono
  una prova in più. Alle altre frequenze ne ha una, tranne 80 accessi al secondo,
  con 5 prove sulla prima applicazione.
- I limiti di accesso erano alzati, perché quelli predefiniti fermano apposta un
  test di carico. L'host stava dietro un proxy simulato, senza TLS.
- La macchina di carico tiene aperte al massimo 1.024 richieste e rinuncia a una
  richiesta dopo 10 secondi.

## Accesso con password

Una password corretta: una verifica Argon2id e una nuova sessione. "Completati"
è quanti accessi l'host ha finito al secondo. La latenza è la mediana, riportata
solo finché l'host tiene il passo: oltre quel punto dipende da quanto dura il
test.

| Accessi al secondo | 0.37.0 completati | 0.37.0 latenza | 0.38.0 completati | 0.38.0 latenza |
| --- | --- | --- | --- | --- |
| 10 | 10 | da 58 a 59 ms | 10 | 64 ms |
| 50 | 50 | 71 ms | 50 | 25 ms |
| 80 | 80 | 272 ms | 80 | 25 ms |
| 100 | da 45 a 60 | oltre la capacità | 100 | 31 ms |
| 150 | 15 | oltre la capacità | 150 | 50 ms |
| 200 | da 18 a 22 | oltre la capacità | da 192 a 196 | oltre la capacità |
| 400 | 21 | oltre la capacità | da 174 a 175 | oltre la capacità |

Su questa macchina la 0.38.0 tiene il passo a 150 accessi al secondo e arriva al
suo limite a circa 200: lì è rimasta indietro nelle prove da 60 secondi, e ha
tenuto il passo in tre prove da 30 secondi, con una mediana da 61 a 71 ms. La
0.37.0 si fermava tra 80 e 90, e oltre quel punto completava
meno accessi di prima, perché molte richieste scadevano: dal 30% al 47% a 100 al
secondo, e oltre il 75% da 150.

Una password sbagliata e un account inesistente costano uguale tra loro, per
scelta di progetto:

| Tentativi al secondo | 0.37.0 completati | 0.37.0 latenza | 0.38.0 completati | 0.38.0 latenza |
| --- | --- | --- | --- | --- |
| 50 | 50 | 45 ms | 50 | da 17 a 18 ms |
| 100 | da 97 a 99 | da 0,4 a 1,4 s | 100 | da 18 a 19 ms |
| 150 | da 42 a 48 | oltre la capacità | 150 | da 21 a 22 ms |
| 250 | da 23 a 26 | oltre la capacità | 250 | da 33 a 36 ms |

Per mezz'ora a 50 accessi al secondo, la 0.38.0 ha risposto a tutte le 90.000
richieste con una mediana di 24 ms e 34 ms al 99° percentile. Con la 0.37.0 erano
62 e 98 ms.

### Più lenta a bassa frequenza

A 10 accessi al secondo la 0.38.0 è più lenta di 5-6 ms, anche se usa metà
del tempo di processore: 41 ms per accesso contro 81. La causa probabile è la
frequenza del processore, che resta bassa quando c'è poco da fare. La 0.37.0 lo
teneva più occupato, in parte con la garbage collection.

Una prova con un altro processo impegnato sulla stessa macchina va in questa
direzione. Due prove da 30 secondi ciascuna, latenza mediana:

| A 10 accessi al secondo | 0.37.0 | 0.38.0 |
| --- | --- | --- |
| Macchina tranquilla | 60 ms | 66 ms |
| Un processo impegnato | da 63 a 64 ms | 61 ms |

Non abbiamo letto la frequenza stessa. Non giudicare una versione solo dalla sua
frequenza di richieste più bassa.

## Richieste di sessione

| Richiesta | Frequenza | 0.37.0 | 0.38.0 |
| --- | --- | --- | --- |
| `GET /auth/session/me` | 1.000/s | da 1,2 a 1,3 ms | 1,2 ms |
| `GET /auth/session/me` | 3.000/s | 2,2 ms | 0,9 ms |
| `GET /auth/session/me` | 6.000/s | oltre la capacità | da 2,0 a 2,1 ms |
| `GET /auth/identity/state` | 1.000/s | 1,6 ms | 1,2 ms |
| `GET /auth/identity/state` | 3.000/s | 4,1 ms | da 2,0 a 2,1 ms |
| `GET /auth/identity/state` | 4.000/s | da 12 a 15 ms | 3,0 ms |

## Costo di una richiesta

Tempo di processore dell'host, memoria gestita allocata e comandi al database,
senza quelli che aprono e chiudono le transazioni, sulla prima applicazione:

| Richiesta | Processore | Allocata | Comandi |
| --- | --- | --- | --- |
| Accesso a 50/s | da 70 a 21 ms | da 104 a 1,3 MB | da 47 a 28 |
| Password sbagliata a 50/s | da 57 a 15 ms | da 103 a 0,5 MB | da 24 a 13 |
| `me` a 3.000/s | da 1,1 a 0,5 ms | da 186 a 81 KB | da 2 a 1 |
| `state` a 3.000/s | da 1,2 a 1,0 ms | da 253 a 144 KB | da 3 a 2 |

Ogni cella va dalla 0.37.0 alla 0.38.0. La memoria allocata da un accesso cala
perché libsodium calcola Argon2id in memoria nativa. Quella memoria non è nella
colonna: prevedila come in
[memoria del container](/tasselli-dotnet/0.39.0/en/production#container-memory).

Dopo circa un minuto a 50 accessi al secondo da un avvio pulito, l'intero processo
usava 386 MB con la 0.38.0 e 593 MB con la 0.37.0, in una prova ciascuna. Il
garbage collector dimensiona l'heap in base alla macchina, quindi in un
container aspettati altri valori.

## Reset della password e link via email

Una richiesta di reset della password o di link di accesso dura sempre almeno
400 ms, così il tempo non dice se l'account esiste. Fino a 400 richieste al
secondo entrambe le versioni rispondono in 401 ms. A 800 al secondo la 0.38.0 lo
fa ancora, e la 0.37.0 impiega oltre 4 secondi.

## Ripetere la misura

Le applicazioni, il generatore di carico e gli script sono in
[`benchmarks/`](https://github.com/fabricatorsltd/tasselli-dotnet/tree/main/benchmarks).
Servono due macchine e PostgreSQL. In modo predefinito usano i pacchetti della
0.37.0 da nuget.org; la pagina lì spiega come misurare un'altra versione.

## Come leggere questi numeri

- Il database girava sulla stessa macchina, dentro una macchina virtuale. Il tuo
  massimo dipende dal database quanto dall'host.
- Un accesso è lavoro per il processore. Conta 40 ms di un core dell'host per
  ciascuno, più il lavoro del database, e tieni libera metà della capacità per i
  picchi.
- I [limiti](/tasselli-dotnet/0.39.0/en/passwords#limits-and-the-client-ip) fermano una rete dopo 300
  tentativi in 15 minuti. Molte reti insieme possono comunque raggiungere i
  massimi qui sopra.
