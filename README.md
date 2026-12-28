# Windows Update Repair Assistant + Network Repair Assistant

**Engineering preview / prerelease — 2026-12-22**  
WURA 0.3.11 RC15.2-dev6 (ReportFix) · NRA 0.6.0-dev33 + dev34-lab · MIT

Due strumenti autonomi per Windows, distribuiti insieme ma non integrati in un singolo esecutore. Interfaccia italiana. Questo archivio è una anteprima di sviluppo, **non una release stabile o una certificazione completa delle riparazioni**.

| Strumento | Avvio | Perimetro |
| --- | --- | --- |
| [WURA](WURA/README.md) | `WURA/AVVIA_PREFLIGHT_READONLY.cmd` | Preflight senza elevazione; motore di riparazione sperimentale separato |
| [NRA](NRA/README.md) | `NRA/payload/AVVIA_DIAGNOSTICA_RETE.cmd` | Diagnostica e simulazioni, nessuna riparazione produttiva abilitata |
| NRA Winsock (opzionale) | `NRA/AVVIA_WINSOCK_READONLY.cmd` | Inventario dei provider di trasporto; non è un reset |

## Prima di eseguire

1. Scaricare l'asset ZIP da una fonte attendibile e confrontare il suo SHA-256 con quello pubblicato separatamente dall'autore (`Get-FileHash -Algorithm SHA256 <percorso ZIP>`). Gli hash interni verificano coerenza, non autenticità; non è inclusa una firma digitale.
2. Estrarre integralmente in una nuova directory NTFS locale fidata, ad esempio `C:\WURA-NRA`. Per WURA evitare parentesi, metacaratteri CMD, junction, collegamenti e cartelle condivise o scrivibili da soggetti non fidati. Non eseguire dal browser/ZIP. Non aggiungere file dentro `payload/`.
3. Usare Windows client AMD64, PowerShell 5.1 nativo a 64 bit. Verifiche native disponibili su build 19045 e 26300; nessuna attestazione di tutte le build Windows 10/11, ARM64 o Windows Server.
4. Avviare soltanto i launcher indicati sopra, senza amministratore, per la valutazione iniziale. Non eseguire i due programmi contemporaneamente. Non disabilitare UAC, antivirus, firewall o protezioni di sistema.

Il launcher operativo sperimentale WURA è `WURA/payload/WURA_Standalone_RC15.bat`: le riparazioni possono alterare il sistema. Usarlo esclusivamente per valutazioni controllate in VM sacrificabili con snapshot e backup verificato. Il rifiuto UAC è stato osservato come errore generico RC1 anziché RC1223; la prova di accettazione UAC della dev6 non è conclusa. Non forzare l'elevazione per superare una guardia.

NRA mantiene bloccati gli esecutori produttivi DNS, DHCP, Winsock e TCP/IP. La nuova raccolta Winsock non verifica i provider namespace, le DLL o WFP; non equivale a backup/rollback. I prototipi, i test di laboratorio e le patch inclusi nel sorgente non vanno eseguiti su un computer operativo e non devono essere usati per sbloccare riparazioni.

## Verifiche e limiti

Leggere [RELEASE_STATUS.md](RELEASE_STATUS.md), [SECURITY.md](SECURITY.md) e le note dei singoli progetti. I risultati storici si riferiscono alle rispettive versioni. Il collaudo Windows 11 fisico in sola lettura è concluso; il delta UAC della VM è incompleto. Nessun log privato, rapporto nativo grezzo o checkpoint è incluso. Le fixture sintetiche/anonymizzate sono conservate per riproducibilità.

Per verificare il contenuto su Linux/macOS con GNU coreutils: `sha256sum --strict -c SHA256SUMS.txt`. Su qualsiasi piattaforma con Python 3: `python WURA/tools/verify_payload.py` e `python NRA/tools/verify_payload.py`. Ulteriori controlli offline: `python WURA/payload/Sorgenti/verifica_integrita.py`. La workflow nella radice esegue verifiche statiche di integrità; non certifica operazioni Windows native.

## Licenza

[MIT](LICENSE), Copyright (c) 2026 Fabio Minelli, per il codice e la documentazione originali di cui il titolare dispone dei diritti. Non concede diritti su componenti Windows o altri materiali di terzi. Nessuna garanzia di riparazione. L'autore deve confermare la titolarità e la redistribuibilità prima di rendere pubblico il repository.

## English summary

Two independent Windows tools. This is an unsigned engineering preview, not a fully certified repair release. WURA has a known UAC cancellation-code mismatch and unverified dev6 elevated startup. NRA production network resets are intentionally disabled. Use the non-elevated read-only launchers first; WURA repairs and lab tests are for disposable VMs only. Keep diagnostic output private. See RELEASE_STATUS.md.
