# Windows Update Repair Assistant + Network Repair Assistant

**Distribuzione MIT — Windows 10 e 11 x64**
WURA 0.3.11 RC15.2-dev6 (ReportFix) · NRA 0.6.0-dev33 + dev34-lab · MIT

Due strumenti autonomi per Windows, distribuiti insieme ma non integrati in un singolo esecutore. Interfaccia italiana. Le note di certificazione specificano le build collaudate, le prove native e le simulazioni.

| Strumento | Avvio | Perimetro |
| --- | --- | --- |
| [WURA](WURA/README.md) | `WURA/AVVIA_PREFLIGHT_READONLY.cmd` | Preflight senza elevazione; motore di riparazione sperimentale separato |
| [NRA](NRA/README.md) | `NRA/payload/AVVIA_DIAGNOSTICA_RETE.cmd` | Diagnostica, simulazioni e ripristino guidato dalle Impostazioni di Windows |
| NRA Winsock (opzionale) | `NRA/AVVIA_WINSOCK_READONLY.cmd` | Inventario dei provider di trasporto; non è un reset |

## Prima di eseguire

1. Scaricare l'asset ZIP da una fonte attendibile e confrontare il suo SHA-256 con quello pubblicato separatamente dall'autore (`Get-FileHash -Algorithm SHA256 <percorso ZIP>`). Gli hash interni verificano coerenza, non autenticità; non è inclusa una firma digitale.
2. Estrarre integralmente in una nuova directory NTFS locale fidata, ad esempio `C:\WURA-NRA`. Per WURA evitare parentesi, metacaratteri CMD, junction, collegamenti e cartelle condivise o scrivibili da soggetti non fidati. Non eseguire dal browser/ZIP. Non aggiungere file dentro `payload/`.
3. Usare Windows client AMD64, PowerShell 5.1 nativo a 64 bit. Verifiche native disponibili su build 19045 e 26300; nessuna attestazione di tutte le build Windows 10/11, ARM64 o Windows Server.
4. Avviare soltanto i launcher indicati sopra, senza amministratore, per la valutazione iniziale. Non eseguire i due programmi contemporaneamente. Non disabilitare UAC, antivirus, firewall o protezioni di sistema.

Il launcher operativo WURA è `WURA/payload/WURA_Standalone_RC15.bat`: le riparazioni possono alterare il sistema. Usarlo esclusivamente per valutazioni controllate in VM sacrificabili con snapshot e backup verificato. Rifiuto UAC, apertura elevata e prova protetta RC73 sono stati verificati su Windows 10 build 19045 e Windows 11 build 26300. Non forzare l'elevazione per superare una guardia.

NRA apre le Impostazioni dopo consenso. La conferma del ripristino avviene in Windows. Gli esecutori automatici DNS, DHCP, Winsock e TCP/IP restano disabilitati. La nuova raccolta Winsock non verifica i provider namespace, le DLL o WFP; non equivale a backup/rollback. I prototipi, i test di laboratorio e le patch inclusi nel sorgente non vanno eseguiti su un computer operativo e non devono essere usati per sbloccare riparazioni.

## Verifiche e limiti

Leggere [RELEASE_STATUS.md](RELEASE_STATUS.md), [SECURITY.md](SECURITY.md) e le note dei singoli progetti. I risultati storici si riferiscono alle rispettive versioni. Il collaudo fisico Windows 11 comprende il reset delle cache e il loro recupero. Il flusso RestoreHealth con danno simulato è verificato in CI. Il ripristino DISM su uno store realmente danneggiato resta fuori dal perimetro certificato. Nessun log privato, rapporto nativo grezzo o checkpoint è incluso. Le fixture sintetiche/anonymizzate sono conservate per riproducibilità.

Per verificare il contenuto su Linux/macOS con GNU coreutils: `sha256sum --strict -c SHA256SUMS.txt`. Su qualsiasi piattaforma con Python 3: `python WURA/tools/verify_payload.py` e `python NRA/tools/verify_payload.py`. Ulteriori controlli offline: `python WURA/payload/Sorgenti/verifica_integrita.py`. GitHub Actions esegue controlli di integrità su Ubuntu e verifiche di sintassi, compilazione e fixture su Windows. I collaudi nativi sono documentati separatamente.

## Licenza

[MIT](LICENSE), Copyright (c) 2026 Fabio Minelli, per il codice e la documentazione originali di cui il titolare dispone dei diritti. Non concede diritti su componenti Windows o altri materiali di terzi. Nessuna garanzia di riparazione. Il titolare ha confermato i diritti di redistribuzione sotto MIT.

## English summary

Two independent Windows tools. This distribution is unsigned. RestoreHealth coverage uses simulated damage and repair outcomes. WURA elevation and protected-workspace tests passed on Windows 10 and 11. NRA guides users to the Windows network reset settings. Its automatic reset commands remain disabled. Use the non-elevated read-only launchers first; WURA repairs and lab tests are for disposable VMs only. Keep diagnostic output private. See RELEASE_STATUS.md.
