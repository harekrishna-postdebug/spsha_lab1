#!/usr/bin/env bash
set -e
python3 gen.py -m md5  -p 123 -o t1.txt && python3 crack.py -m ddd t1.txt
python3 gen.py -m sha1 -p abc -o t2.txt && python3 crack.py -m lll t2.txt
python3 gen.py -m md5  -p Ab3 -o t3.txt && python3 crack.py -m uad t3.txt
