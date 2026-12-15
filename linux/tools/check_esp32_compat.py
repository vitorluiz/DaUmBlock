#!/usr/bin/env python3
"""Compile the actual firmware hash functions and verify shared golden vectors."""
import json
from pathlib import Path
import re
import subprocess
import tempfile
import sys

root=Path(__file__).resolve().parents[2]
source=(root/"hash_engine.h").read_text()
functions=[]
for name in ("fnv1a64","splitmix64"):
    functions.append(re.search(rf"^inline uint64_t {name}\(.*?^\}}",source,re.M|re.S).group(0))
domains=["", "a", "hello", "ads.example", "tracker.example", "www.google.com", "xn--bcher-kva.example"]
program='#include <cstdint>\n#include <cstdio>\n'+"\n".join(functions)
program+='\nint main(){const char* domains[]={'+','.join(json.dumps(d) for d in domains)+'};\n'
program+='for(auto d:domains){auto h=fnv1a64(d),m=splitmix64(h); std::printf("%llu %llu %llu %llu\\n",(unsigned long long)h,(unsigned long long)(h&131071),(unsigned long long)(m&131071),(unsigned long long)(splitmix64(m)&131071));}}'
with tempfile.TemporaryDirectory() as tmp:
    cpp=Path(tmp)/"vectors.cpp";exe=Path(tmp)/"vectors";cpp.write_text(program)
    subprocess.run(["c++","-std=c++11","-Wall","-Wextra","-Werror",str(cpp),"-o",str(exe)],check=True)
    lines=subprocess.check_output([str(exe)],text=True).splitlines()
vectors=[]
for domain,line in zip(domains,lines,strict=True):
    h,*bits=map(int,line.split());vectors.append({"domain":domain,"hash":h,"bits":bits})
path=root/"linux/testdata/esp32_hash_vectors.json"
if "--write" in sys.argv:
    path.parent.mkdir(parents=True,exist_ok=True);path.write_text(json.dumps(vectors,indent=2)+"\n")
elif json.loads(path.read_text())!=vectors:
    raise SystemExit("ESP32 hash functions changed: update the Linux implementation and golden vectors together")
print("ESP32 FNV-1a and Bloom vectors match")
