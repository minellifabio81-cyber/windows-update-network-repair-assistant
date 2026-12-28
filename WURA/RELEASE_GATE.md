# Release gate — engineering preview; stable release HOLD

- MIT scelta dall'autore; fixture SFC reali sostituite da fixture sintetiche.
- Preflight dev6 su Windows 11 build 26300: PASS con ReportFix; collaudo CMD e SCM/ACL acquisito nello storico.
- VM Windows 10 build 19045: preflight e propagazione CMD osservati; UAC annullato con RC1 invece di RC1223: FAIL. Accettazione UAC dev6: SKIP.
- Motori precedenti verificati nelle rispettive baseline; copertura nativa integrale dev6 non attestata. Non trasferire indiscriminatamente certificazioni di versioni precedenti.
- Nessuna firma o staging privilegiato autenticato; provenienza e diritti di terzi da confermare dal titolare.
- CI GitHub reale non eseguita; pubblicazione non effettuata.

Perimetro proposto: anteprima di sviluppo, valutazione in sola lettura e motore di riparazione solo in VM controllata. Nessuna autorizzazione di release stabile. Vedere ../RELEASE_STATUS.md.
