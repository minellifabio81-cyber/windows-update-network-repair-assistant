# Sicurezza

Anteprima non firmata. Verificare hash e provenienza indipendente; usare solo directory locali fidate, senza reparse point o scrittori non fidati. Nessun handoff autenticato o firma del BAT: la verifica interna non protegge da sostituzione del sorgente prima dell'elevazione. Non forzare l'UAC, non alterare ACL, non cancellare lock protetti. Usare VM sacrificabili e snapshot per riparazioni. Un punto di ripristino non equivale a backup integrale. I log sono privati e possono contenere dati personali; non allegarli a issue pubbliche. Vedere ../SECURITY.md e RELEASE_GATE.md.
