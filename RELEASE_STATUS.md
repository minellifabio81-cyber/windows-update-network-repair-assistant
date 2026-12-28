# Revisione ingegneristica finale — 22 dicembre 2026

**Esito: candidato per prerelease di sviluppo, non release stabile.**  
WURA 0.3.11 RC15.2-dev6 ReportFix + NRA 0.6.0-dev33 con companion dev34-lab.

## Provenienza e perimetro

Sorgente: archivio privato cumulativo ReportFix del 22 dicembre, SHA-256 `64f6911ffe57692c7ba59b9f505bf30b3f677f3579d8e5290a80cc4095d6b80f`. La revisione ha verificato il suo CRC e i 172 hash del manifest nonché i 130 hash dei candidati. Il BAT WURA SHA-256 `45ee07596517314e41e382da8d7306db453606ce82ab095fa3b07a9e9ae0cc51` resta invariato. La raccolta NRA usa il medesimo sorgente C# osservato nei collaudi. Nessun motore, fixture, launcher o verificatore operativo modificato in questo confezionamento. Sono aggiornati soltanto documentazione, regole Git e workflow radice; gli archivi privati, i collaudatori cumulativi esterni e i report nativi sono esclusi.

## Evidenze native riesaminate

| Ambiente | Risultato | Limite |
| --- | --- | --- |
| Windows 11 client build 26300 | Delta in sola lettura 5/5 PASS; revisore indipendente accetta il rapporto e la storia | Non prova riparazioni native |
| Windows 10 VM build 19045 | 5 PASS, 1 FAIL, 1 SKIP; hash del rapporto e storico coerenti | Revisore indipendente rifiuta correttamente il delta incompleto |
| WURA preflight/ReportFix | PASS su Win11, preflight osservato su Win10 | UAC dev6 non pienamente certificato |
| WURA rifiuto UAC dev6 | Operatore ha confermato il rifiuto; RC1 invece di RC1223, FAIL | L'eccezione PowerShell non espone il codice nativo specifico; menu elevato non osservato |
| WURA accettazione UAC dev6 | SKIP | Non trasferire il PASS di versioni precedenti |
| NRA raccolta trasporto | 16+16 voci Win10; 14+14 Win11, evidenze riutilizzate e verificate | Solo provider di trasporto, non reset o rollback |

I rapporti nativi originali dichiarano `NativeRepairCertified=false` e `ReleaseAuthorized=false`. Nessuna nuova prova mutativa Windows è stata eseguita in questa revisione Linux. I risultati storici di fixture, riparazioni e rollback valgono per le rispettive baseline; non sono una nuova certificazione delle versioni esatte attuali. Non sono stati rieseguiti i test storici non interessati dal confezionamento.

## Rilievi aperti

1. WURA: correzione completa del codice di annullamento UAC e conferma dell'accettazione dev6; copertura nativa integrale non conclusa. Preflight conservativo e manifest non costituiscono autenticazione del sorgente privilegiato. Nessuna firma/staging autenticato.
2. NRA: il payload produttivo è diagnostico; esecutori mutativi bloccati. Il precedente Winsock RC0 ha lasciato una revisione per rinumerazione del catalogo. Il precedente TCP/IP ha restituito RC1 con accesso negato; la risorsa non è stata identificata. Nessuna promessa di equivalenza integrale o di riparazione.
3. Privacy: nessun log reale o archivio di evidenze incluso. Fixture SFC sintetiche; fixture NRA contiene descrizioni sintetiche, GUID di esempio e indirizzi di documentazione/rete di test. Scansione mirata di credenziali, chiavi, indirizzi e-mail, MAC e percorsi personali; nessuna chiave/token evidente, percorso Unicode di esempio presente in un test. Questa scansione non è garanzia assoluta di assenza di dati sensibili. I report generati vanno mantenuti privati.
4. Licenza: MIT scelta dall'autore. Il titolare deve confermare la provenienza e i diritti di redistribuzione di tutto il codice; nessuna verifica legale o firma eseguita.
5. GitHub: workflow di integrità statica predisposta per repository combinato. CI remota e pubblicazione non effettuate; nessuna certificazione nativa fornita dalla CI statica.

## Decisione

Distribuzione proposta esclusivamente come prerelease sperimentale: WURA con preflight in sola lettura e motore riservato a VM controllate, NRA come diagnostica in sola lettura. NO-GO per una release stabile o una dichiarazione di riparazione completa. L'archivio può essere valutato dal titolare per la pubblicazione sotto MIT con questi limiti chiaramente esposti. Non pubblicare i checkpoint privati. Il file SHA256SUMS.txt verifica il contenuto; l'hash esterno dell'asset ZIP va distribuito separatamente. La pubblicazione effettiva non è stata eseguita.
