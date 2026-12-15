"""Fixed empty WFP worker sources; caller must separately approve and pin its runtime.

No process is launched here. BOOTSTRAP requires an isolated, no-site interpreter
and an original bounded Job parent; source framing has no native IO deadline.
"""

import base64
import hashlib
import json
from importlib.resources import files

from .errors import ClientError

MAX_PAYLOAD = 196608
_APPROVED = {
    "__init__.py": "e149bc06f545fa23fe179ab32354536dcf8d4bd8a625d50f4c7148a0354ffe6a",
    "errors.py": "fe1e94da7e5905fb8796d02e3ee844a63a309eb16f4898361ce5055e178eb92a",
    "json_contract.py": "cfeaddc8c05bb14000dc073d69bef3cba5eefa1058e357d26dc3e28af5882c51",
    "key_process.py": "1914cf99c0e735c4b0b1d2f8e47db1b8efef62b73a9e4b1e36304f2bd5caab59",
    "private_storage.py": "e107d99e5c86fca2251746ed3ba9d34099fb6b972aca8be4cf4fc22e36a0f881",
    "process_identity.py": "d00a250c6e0a4d93e88780af259e1f358eccc69c9348044a5d5c0ca5eba2023e",
    "process_identity_windows.py": (
        "191bd2b30d73e3ece7b9e243d3c39a73776ddd5582ea2506160bc99149b1299b"
    ),
    "vpn_runtime_windows.py": "3a3cf162acfa9da46e796e447a46068100a33f3ac590027dc0f14b6582532571",
    "windows_adapter_native.py": "0a1ee22ae99462791ede6dc0c1c03648aba4e3ba47036fc3953b4f6dfb2dcefc",
    "windows_interface_ids.py": "2646202c4b71a2e2e939ababd6120e21ea1813ec25af7427868ccb9d76c78800",
    "windows_read_pipe.py": "a8218a164c7affd96af3390eb2ab0171684256a85c12cee992c748dc7704b47f",
    "windows_wfp_session.py": "44aaf5de500a53f5feb827b9ae7393a66546b84de9d990464cf6632fda8ca98d",
    "windows_wfp_worker.py": "32a79282b4b18250e01f0ff5c6d9db507839b20cc33cb7e18d39c547b09cf627",
}


def source_capsule():
    """Copy and verify the bundled fixed dependency closure into immutable bytes."""
    sources = {}
    try:
        for name, digest in _APPROVED.items():
            with files(__package__).joinpath(name).open("rb") as stream:
                raw = stream.read(MAX_PAYLOAD + 1)
            if len(raw) > MAX_PAYLOAD or hashlib.sha256(raw).hexdigest() != digest:
                raise ValueError("Source differs")
            sources[name] = base64.b64encode(raw).decode("ascii")
        payload = json.dumps(
            {"v": 1, "sources": sources}, sort_keys=True, separators=(",", ":"), ensure_ascii=True
        ).encode("ascii")
        if not 0 < len(payload) <= MAX_PAYLOAD:
            raise ValueError("Source bound")
        return f"{len(payload):08x}\n".encode("ascii") + payload
    except (OSError, ValueError, TypeError) as exc:
        raise ClientError(
            "windows_wfp_capsule_refused", "The fixed worker source was refused."
        ) from exc


# Standalone child code: no caller-selected module/path or package disk fallback.
BOOTSTRAP = (
    "APPROVED = "
    + repr(_APPROVED)
    + "\n"
    + r"""
import base64,hashlib,importlib.abc,importlib.util,json,os,re,sys
MAX_PAYLOAD=196608

def reject():
 raise ValueError('Fixed source capsule refused')

def pairs(items):
 result={}
 for key,value in items:
  if key in result:reject()
  result[key]=value
 return result

def exact(fd,size):
 data=bytearray()
 while len(data)<size:
  raw=os.read(fd,min(4096,size-len(data)))
  if not raw:reject()
  data.extend(raw)
 return bytes(data)

def read_frame(fd):
 prefix=exact(fd,9)
 if re.fullmatch(b'[0-9a-f]{8}\n',prefix) is None:reject()
 length=int(prefix[:8],16)
 if not 0<length<=MAX_PAYLOAD:reject()
 return exact(fd,length)

def decode(raw):
 if type(raw) is not bytes or not 0<len(raw)<=MAX_PAYLOAD:reject()
 value=json.loads(raw.decode('ascii'),object_pairs_hook=pairs)
 if (type(value) is not dict or set(value)!={'v','sources'} or
     type(value['v']) is not int or value['v']!=1):reject()
 values=value['sources']
 if type(values) is not dict or set(values)!=set(APPROVED):reject()
 sources={}
 for name,digest in APPROVED.items():
  encoded=values[name]
  if type(encoded) is not str:reject()
  source=base64.b64decode(encoded,validate=True)
  if base64.b64encode(source).decode('ascii')!=encoded:reject()
  if hashlib.sha256(source).hexdigest()!=digest:reject()
  module='maskproxy_device'+('' if name=='__init__.py' else '.'+name[:-3])
  sources[module]=source
 return sources

class Memory(importlib.abc.MetaPathFinder,importlib.abc.Loader):
 def __init__(self,sources):self.sources=sources
 def find_spec(self,name,path=None,target=None):
  if name=='maskproxy_device' or name.startswith('maskproxy_device.'):
   if name not in self.sources:raise ModuleNotFoundError('Unapproved worker module')
   return importlib.util.spec_from_loader(name,self,is_package=name=='maskproxy_device')
 def create_module(self,spec):return None
 def exec_module(self,module):
  module.__file__='<maskproxy-fixed-memory/'+module.__name__+'>'
  exec(compile(self.sources[module.__name__],module.__file__,'exec',dont_inherit=True),module.__dict__)

def main():
 if not (sys.flags.isolated and sys.flags.ignore_environment and
         sys.flags.no_site and sys.dont_write_bytecode):reject()
 if any(n=='maskproxy_device' or n.startswith('maskproxy_device.') for n in sys.modules):reject()
 sources=decode(read_frame(sys.stdin.fileno()))
 sys.meta_path.insert(0,Memory(sources))
 from maskproxy_device.windows_wfp_worker import main as worker
 return worker()

try:
 code=main()
except BaseException:
 code=2
raise SystemExit(code)
"""
)
