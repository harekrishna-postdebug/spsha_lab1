# Лаба 1 — IKEv1 Aggressive PSK

- `gen.py` — генерация задания
- `crack.py` — перебор по маске

Формулы:
    SKEYID = prf(PSK, Ni|Nr)
    HASH_R = prf(SKEYID, g_y|g_x|Cr|Ci|SAi|IDr)

Формат: Ni*Nr*g_x*g_y*Ci*Cr*SAi*IDr*HASH

Запуск:
    python3 gen.py -m md5 -p 123 -o t.txt
    python3 crack.py -m ddd t.txt

Маска: a=буквы+цифры, d=цифры, l=строчные, u=заглавные.
Алгоритм по длине HASH: 16 байт=MD5, 20=SHA1.
