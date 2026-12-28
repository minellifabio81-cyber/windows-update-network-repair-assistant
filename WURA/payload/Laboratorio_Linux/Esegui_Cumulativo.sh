#!/usr/bin/env bash
set -euo pipefail
cd "$(dirname "$0")/.."
PS=${WURA_PWSH:-pwsh}
LOG=${WURA_LAB_LOG:-Evidenze_Laboratorio}
mkdir -p "$LOG"
run() {
  local file=$1 expected=$2 name; name=$(basename "$file" .ps1)
  local rc=0
  rm -f "$LOG/$name.rc"
  timeout 180 "$PS" -NoLogo -NoProfile -File "$file" > "$LOG/$name.log" 2>&1 || rc=$?
  printf '%s\n' "$rc" > "$LOG/$name.rc"
  if [[ $rc != 0 ]] || ! grep -Fxq "TOTAL=$expected PASS=$expected FAIL=0" "$LOG/$name.log"; then
    echo "FAIL $name RC=$rc"; tail -n 10 "$LOG/$name.log"; return 1
  fi
  echo "PASS $name $expected/$expected"
}
files=(Collaudo_Transazioni.ps1 Collaudo_SingleProcess.ps1 Collaudo_Interruzioni.ps1 Laboratorio_Linux/Guardie.ps1 Laboratorio_Linux/SFC.ps1 Collaudo_Guardia_Produzione.ps1 Collaudo_Guardia_SCM.ps1 Collaudo_Inventario.ps1 Collaudo_CacheAcl.ps1 Collaudo_Prova_Protetta.ps1 Laboratorio_Linux/CertificatoreGate.ps1)
counts=(57 32 6 38 15 14 13 15 14 14 13)
pids=(); total=0
for i in "${!files[@]}"; do
  run "${files[$i]}" "${counts[$i]}" & pids+=("$!"); total=$((total+counts[$i]))
done
failed=0; for p in "${pids[@]}"; do wait "$p" || failed=1; done
if [[ $failed != 0 ]]; then echo 'CUMULATIVE_FAIL'; exit 1; fi
python3 Sorgenti/verifica_integrita.py > "$LOG/Integrita.log"
printf 'TOTAL_LINUX=%s PASS=%s FAIL=0\n' "$total" "$total"
