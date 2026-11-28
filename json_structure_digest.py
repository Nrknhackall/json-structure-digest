"""Calculate privacy-preserving deterministic fingerprints for JSON files."""
from __future__ import annotations
import argparse,hashlib,json,sys
from pathlib import Path
from typing import Any
class JSONInputError(ValueError): pass

def _object(pairs:list[tuple[str,Any]])->dict[str,Any]:
    result={}
    for key,value in pairs:
        if key in result: raise JSONInputError("duplicate object key")
        result[key]=value
    return result

def _reject_constant(_:str)->None: raise JSONInputError("non-standard numeric constant")

def fingerprint(path:str|Path)->dict[str,Any]:
    source=Path(path)
    try:
        raw=source.read_bytes()
        text=raw.decode("utf-8-sig",errors="strict")
        value=json.loads(text,object_pairs_hook=_object,parse_constant=_reject_constant)
        canonical=json.dumps(value,ensure_ascii=True,sort_keys=True,separators=(",",":"),allow_nan=False).encode("ascii")
    except UnicodeDecodeError as exc: raise JSONInputError("file is not valid UTF-8") from exc
    except json.JSONDecodeError as exc: raise JSONInputError(f"invalid JSON at line {exc.lineno}, column {exc.colno}") from exc
    except OSError: raise
    except (TypeError,ValueError) as exc:
        if isinstance(exc,JSONInputError): raise
        raise JSONInputError("JSON could not be deterministically encoded") from exc
    return {"file":str(source),"input_bytes":len(raw),"canonical_bytes":len(canonical),"sha256":hashlib.sha256(canonical).hexdigest()}

def compare(paths:list[str])->dict[str,Any]:
    results=[]; errors=[]
    for path in paths:
        try: results.append(fingerprint(path))
        except (OSError,JSONInputError) as exc: errors.append({"file":path,"error":str(exc)})
    hashes={item["sha256"] for item in results}
    return {"files":results,"all_equal":len(paths)>1 and len(results)==len(paths) and len(hashes)==1,"errors":errors,"ok":not errors}

def main(argv:list[str]|None=None)->int:
    p=argparse.ArgumentParser(description="Fingerprint JSON structure without printing its values.")
    p.add_argument("files",nargs="+",help="one JSON file to fingerprint, or multiple files to compare")
    p.add_argument("--format",choices=("text","json"),default="text"); a=p.parse_args(argv)
    result=compare(a.files)
    if a.format=="json": print(json.dumps(result,ensure_ascii=True,indent=2))
    else:
        for item in result["files"]: print(f"{item['file']}: sha256={item['sha256']} canonical_bytes={item['canonical_bytes']}")
        for item in result["errors"]: print(f"{item['file']}: invalid ({item['error']})",file=sys.stderr)
        if len(result["files"])>1 and result["ok"]: print("all equal" if result["all_equal"] else "different structures")
    return 2 if result["errors"] else 0
if __name__=="__main__": raise SystemExit(main())
