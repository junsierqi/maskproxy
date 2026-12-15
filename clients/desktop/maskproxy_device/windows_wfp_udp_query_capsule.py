"""Fixed compressed read-only query-worker sources; no interpreter approval or launch.

All lengths and hashes are bundled constants. Framing retains the192KiB bound;
native IO/SQL deadlines require a separately approved original Job parent.
"""

import base64
import hashlib
import json
import zlib
from importlib.resources import files

from .errors import ClientError

MAX_PAYLOAD = 196608
_APPROVED = {
    "__init__.py": ("e149bc06f545fa23fe179ab32354536dcf8d4bd8a625d50f4c7148a0354ffe6a", 82),
    "errors.py": ("fe1e94da7e5905fb8796d02e3ee844a63a309eb16f4898361ce5055e178eb92a", 291),
    "json_contract.py": ("cfeaddc8c05bb14000dc073d69bef3cba5eefa1058e357d26dc3e28af5882c51", 1387),
    "key_process.py": ("1914cf99c0e735c4b0b1d2f8e47db1b8efef62b73a9e4b1e36304f2bd5caab59", 9350),
    "private_storage.py": (
        "e107d99e5c86fca2251746ed3ba9d34099fb6b972aca8be4cf4fc22e36a0f881",
        20242,
    ),
    "process_identity.py": (
        "d00a250c6e0a4d93e88780af259e1f358eccc69c9348044a5d5c0ca5eba2023e",
        8926,
    ),
    "process_identity_windows.py": (
        "191bd2b30d73e3ece7b9e243d3c39a73776ddd5582ea2506160bc99149b1299b",
        7353,
    ),
    "vpn_runtime_windows.py": (
        "3a3cf162acfa9da46e796e447a46068100a33f3ac590027dc0f14b6582532571",
        4782,
    ),
    "windows_adapter_native.py": (
        "0a1ee22ae99462791ede6dc0c1c03648aba4e3ba47036fc3953b4f6dfb2dcefc",
        20278,
    ),
    "windows_interface_ids.py": (
        "2646202c4b71a2e2e939ababd6120e21ea1813ec25af7427868ccb9d76c78800",
        22776,
    ),
    "windows_read_pipe.py": (
        "a8218a164c7affd96af3390eb2ab0171684256a85c12cee992c748dc7704b47f",
        2759,
    ),
    "windows_wfp_session.py": (
        "a50082c9ea83256b6d2630796f467fba23faddf4fb05890bcae2eb652e81c57b",
        9554,
    ),
    "windows_wfp_udp_query.py": (
        "c58fac9881469346a5d44bf44fdcbd999c427ee7e54feacfb0b6fac9d86f480f",
        10441,
    ),
    "windows_wfp_udp_query_worker.py": (
        "d140e81abcf8a7bf480eb640acabb1059392d71365018c66d1664d648f4c1ec9",
        3738,
    ),
}
RAW_TOTAL = sum(size for _, size in _APPROVED.values())


def source_capsule():
    """Copy exact approved bytes with fixed per-file bounds before compression."""
    values = {}
    try:
        for name, (digest, size) in _APPROVED.items():
            with files(__package__).joinpath(name).open("rb") as stream:
                raw = stream.read(size + 1)
            if (
                type(raw) is not bytes
                or len(raw) != size
                or hashlib.sha256(raw).hexdigest() != digest
            ):
                raise ValueError("Source differs")
            values[name] = base64.b64encode(zlib.compress(raw, level=9)).decode("ascii")
        payload = json.dumps(
            dict(v=2, sources=values), sort_keys=True, separators=(",", ":"), ensure_ascii=True
        ).encode("ascii")
        if not 0 < len(payload) <= MAX_PAYLOAD:
            raise ValueError("Source bound")
        return f"{len(payload):08x}\n".encode("ascii") + payload
    except (OSError, ValueError, TypeError, zlib.error) as error:
        raise ClientError(
            "windows_wfp_udp_query_capsule_refused", "The fixed filtering source was refused."
        ) from error


BOOTSTRAP = (
    "APPROVED = "
    + repr(_APPROVED)
    + "\n"
    + r"""
import base64,hashlib,importlib.abc,importlib.util,json,os,re,sys,zlib
MAX_PAYLOAD=196608
RAW_TOTAL=sum(size for _,size in APPROVED.values())

def reject():
 raise ValueError('Fixed compressed source refused')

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
 value=json.loads(raw.decode('ascii'),object_pairs_hook=pairs,parse_constant=lambda _:reject())
 if (type(value) is not dict or set(value)!={'v','sources'} or
     type(value['v']) is not int or value['v']!=2):reject()
 values=value['sources']
 if type(values) is not dict or set(values)!=set(APPROVED):reject()
 sources={};total=0
 for name,(digest,size) in APPROVED.items():
  encoded=values[name]
  if type(encoded) is not str:reject()
  compressed=base64.b64decode(encoded,validate=True)
  if base64.b64encode(compressed).decode('ascii')!=encoded:reject()
  decoder=zlib.decompressobj(zlib.MAX_WBITS)
  source=decoder.decompress(compressed,size+1)
  if (len(source)!=size or not decoder.eof or decoder.unused_data or
      decoder.unconsumed_tail or hashlib.sha256(source).hexdigest()!=digest):reject()
  total+=len(source)
  if total>RAW_TOTAL:reject()
  module='maskproxy_device'+('' if name=='__init__.py' else '.'+name[:-3])
  sources[module]=source
 if total!=RAW_TOTAL:reject()
 return sources

class Memory(importlib.abc.MetaPathFinder,importlib.abc.Loader):
 def __init__(self,sources):self.sources=sources
 def find_spec(self,name,path=None,target=None):
  if name=='maskproxy_device' or name.startswith('maskproxy_device.'):
   if name not in self.sources:raise ModuleNotFoundError('Unapproved filtering module')
   return importlib.util.spec_from_loader(name,self,is_package=name=='maskproxy_device')
 def create_module(self,spec):return None
 def exec_module(self,module):
  module.__file__='<maskproxy-udp-query-memory/'+module.__name__+'>'
  exec(compile(self.sources[module.__name__],module.__file__,'exec',dont_inherit=True),module.__dict__)

def main():
 if not (sys.flags.isolated and sys.flags.ignore_environment and
         sys.flags.no_site and sys.dont_write_bytecode):reject()
 if any(n=='maskproxy_device' or n.startswith('maskproxy_device.') for n in sys.modules):reject()
 sources=decode(read_frame(sys.stdin.fileno()))
 sys.meta_path.insert(0,Memory(sources))
 from maskproxy_device.windows_wfp_udp_query_worker import main as worker
 return worker()

try:
 code=main()
except BaseException:
 code=2
raise SystemExit(code)
"""
)
