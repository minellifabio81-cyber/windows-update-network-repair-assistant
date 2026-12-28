# Network Repair Assistant (NRA)

**0.6.0-dev33 con ripristino guidato — candidato ricostruito**

Diagnostica autonoma, topologia, evidenze, simulazioni, Unicode e fotografie diagnostiche. I 60 file del payload corrispondono al kit verificato con ripristino guidato. **Flush DNS, rinnovo DHCP, reset Winsock e reset TCP/IP NON sono abilitati come esecutori produttivi.** I prototipi non sono strumenti operativi. Nessuna fusione o avvio concorrente con WURA.

## Avvio

Doppio clic su `payload/AVVIA_DIAGNOSTICA_RETE.cmd`, senza amministratore. Attendere la verifica di integrità; utilizzare il menu diagnostico. L’opzione [8] può aprire le Impostazioni. Windows gestisce la conferma del ripristino e l’eventuale riavvio. Il percorso guidato è stato collaudato su Windows 10 build 19045 e Windows 11 build 26300. Non aggiungere file o directory nel `payload/`, neppure `.git` o report. Desktop disponibile per i log. Le prove storiche su Win10 19045 e Win11 26300 hanno riportato 16 PASS, 0 FAIL e 1 REVIEW ciascuna (dump Winsock vuoto). REVIEW non è né un guasto dimostrato né autorizzazione a riparare. La compatibilità universale non è attestata.

## Winsock — companion sperimentale in sola lettura

`AVVIA_WINSOCK_READONLY.cmd`, utenza ordinaria, nessun UAC. Le API WSCEnumProtocols/WSCEnumProtocols32 e WSCGetProviderPath/WSCGetProviderPath32 osservano i cataloghi di trasporto due volte e verificano coerenza. Raccolta osservata su build 19045 e 26300. Il JSON contiene nomi, percorsi locali e binding pseudonimo: **non pubblicarlo**. Non include provider namespace, integrità DLL o WFP, non equivale a backup, riparazione o equivalenza completa. `engineering/Review-TransportCatalog.py` mantiene la classificazione REVIEW anche per campi coincidenti.

`engineering/GlobalResetReview.psm1` distingue codice di uscita, log, hash e indizi di accesso negato IT/EN. Non identifica con certezza la risorsa negata e non autorizza nuovi reset. Il precedente TCP/IP ha avuto esito parziale (RC1 e accesso negato). Non usare i prototipi per sbloccare o ripetere operazioni. Tutti i test privilegiati e le patch storiche in payload sono esclusivamente materiale di sviluppo, da non eseguire sul PC operativo.

## Sviluppo

`python3 tools/verify_payload.py`; il runner storico è `python3 payload/Tests/Run-StandaloneLab.py --pwsh /absolute/path/to/pwsh --out /absolute/external/logs`. Fixture offline, non certificazione Windows. I file `engineering/` sono sorgenti sperimentali e non fanno parte del payload operativo.

Vedere [RELEASE_GATE.md](RELEASE_GATE.md), [SECURITY.md](SECURITY.md) e [../RELEASE_STATUS.md](../RELEASE_STATUS.md). Licenza MIT nei limiti dei diritti del titolare; vedere LICENSE e LICENSE_STATUS.md.
