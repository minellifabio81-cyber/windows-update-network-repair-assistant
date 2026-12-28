# Windows Update Repair Assistant (WURA)

**0.3.11 RC15.2-dev6 — ReportFix, engineering preview (2026-12-22)**

Assistente conservativo per diagnostica e riparazione Windows Update. Il motore WURA e i payload incorporati sono conservati. La nuova guardia verifica host e percorso prima e dopo l'elevazione: Windows client AMD64, Windows PowerShell 5.1 x64, Windows 10 build 19041–19045 o Windows 11 build 22000–99999. Questi intervalli sono una politica di ammissione, non una certificazione di compatibilità universale. Il preflight rifiuta host non verificabili, CMD WOW64, UNC, unità non fisse, reparse point, ADS e metacaratteri nel percorso.

## Avvio in sola lettura

Estrarre l'intero pacchetto in un percorso locale fidato, ad esempio `C:\WURA-NRA`. Avviare `AVVIA_PREFLIGHT_READONLY.cmd` normalmente, senza amministratore. Il rapporto `WURA_dev6_Preflight_*.txt` è locale e privato. Non richiede UAC e non avvia riparazioni.

## Motore di riparazione (sperimentale)

`payload/WURA_Standalone_RC15.bat` è il launcher originale dev6. Le funzioni possono modificare cache, servizi e altri componenti Windows. Usarlo soltanto in VM sacrificabili con snapshot e backup verificato, dopo aver verificato provenienza e hash. Nessuna esecuzione concorrente con NRA. Non usare il bridge CMD direttamente. Non avviare i certificatori di laboratorio su un sistema operativo di uso quotidiano.

**Limite noto UAC:** il rifiuto dell'elevazione è stato osservato senza comparsa del menu, ma Windows PowerShell 5.1 ha restituito RC1 (eccezione generica) invece del previsto RC1223. La prova di accettazione UAC dev6 non è stata eseguita. La correzione ReportFix riguarda soltanto la serializzazione del rapporto di preflight; non risolve questo limite. Non forzare il ramo di avvio manuale per aggirare un blocco. L'assenza di una firma e di staging autenticato limita le garanzie dell'elevazione.

## Sviluppo

- `python3 tools/verify_payload.py`
- `python3 payload/Sorgenti/verifica_integrita.py`
- `pwsh -NoProfile -File tools/Audit-WuraSyntax.ps1`
- `pwsh -NoProfile -File tools/Test-WuraHostGuard.ps1`

Il certificatore storico `payload/AVVIA_CERTIFICAZIONE_RC15_2.cmd` è riservato alla VM Win10 19045 e non rappresenta una certificazione Windows 11. I file `fixture_sfc_*.txt` sono sintetici; nessun log CBS originale è distribuito. Leggere [RELEASE_GATE.md](RELEASE_GATE.md), [SECURITY.md](SECURITY.md) e [../RELEASE_STATUS.md](../RELEASE_STATUS.md).

Licenza MIT nei limiti dei diritti del titolare, vedere LICENSE e LICENSE_STATUS.md.
