"""Windows no-UI entry. Host calls start()/wait() without starting a shell.
The resident host only selects an inactive desktop; the official worker and all
project CLI code still run in the pinned external Python. Never switch desktops.
"""
import ctypes as c
import json
import os
from pathlib import Path
import subprocess as sp
import sys
import uuid

ROOT = Path(__file__).resolve().parents[1]
PY = os.environ.get("FPG_PYTHON", sys.executable)
HERE = str(Path(__file__).resolve())
NO_WINDOW, HIDE = 0x08000000, 0
PREFIX = "FPG_Quiet_"


def _win():
    u=c.WinDLL("user32",use_last_error=True); k=c.WinDLL("kernel32",use_last_error=True)
    def bind(d,n,ret,args):
        v=getattr(d,n);v.restype=ret;v.argtypes=args
    h=c.c_void_p;u32=c.c_uint32
    bind(u,"GetProcessWindowStation",h,[]);bind(u,"GetThreadDesktop",h,[u32])
    bind(u,"OpenInputDesktop",h,[u32,c.c_int,u32]);bind(u,"CloseDesktop",c.c_int,[h])
    bind(u,"GetUserObjectInformationW",c.c_int,[h,c.c_int,h,u32,c.POINTER(u32)])
    bind(u,"CreateDesktopW",h,[c.c_wchar_p,c.c_wchar_p,h,u32,u32,h])
    bind(k,"GetConsoleWindow",h,[]);bind(k,"GetCurrentThreadId",u32,[])
    return u,k


def _name(u,h):
    b=c.create_unicode_buffer(512);n=c.c_uint32()
    if not h or not u.GetUserObjectInformationW(h,2,b,c.sizeof(b),c.byref(n)):
        raise c.WinError(c.get_last_error())
    return b.value


def snapshot():
    u,k=_win();h=u.OpenInputDesktop(0,False,1)
    if not h:raise c.WinError(c.get_last_error())
    try:
        return dict(station=_name(u,u.GetProcessWindowStation()),
                    desktop=_name(u,u.GetThreadDesktop(k.GetCurrentThreadId())),
                    input_desktop=_name(u,h),has_console=bool(k.GetConsoleWindow()))
    finally:u.CloseDesktop(h)


def _private(expected):
    s=snapshot()
    if not expected.startswith(PREFIX) or len(expected)!=len(PREFIX)+32 or (
        s["station"].lower()!="winsta0" or s["desktop"]!=expected or
        s["input_desktop"].casefold()==expected.casefold() or s["has_console"]):
        raise RuntimeError("PRIVATE_NO_CONSOLE_DESKTOP_NOT_VERIFIED: "+str(s))
    return s


def hidden():
    si=sp.STARTUPINFO();si.dwFlags=sp.STARTF_USESHOWWINDOW;si.wShowWindow=HIDE
    return dict(startupinfo=si,creationflags=NO_WINDOW,shell=False,close_fds=True)


def _dir(dest,new):
    out=Path(dest).resolve()
    if not out.is_relative_to((ROOT/"work/session").resolve()) or out==(ROOT/"work/session").resolve():
        raise ValueError("new run directory under work/session required")
    if new:out.mkdir(parents=True,exist_ok=False)
    return out


def start(python_args, dest):
    """Return an in-memory ticket. Never call through interactive cmd/PowerShell."""
    import win32api,win32process
    if not Path(PY).is_file() or not isinstance(python_args,(list,tuple)) or not python_args:
        raise ValueError("pinned external Python and explicit argv required")
    if any(not isinstance(x,str) or "\0" in x for x in python_args):raise ValueError("invalid argv")
    origin=snapshot()
    if origin['station'].lower()!="winsta0":raise RuntimeError("unsupported host station")
    u,_=_win();desk=PREFIX+uuid.uuid4().hex
    c.set_last_error(0);hd=u.CreateDesktopW(desk,None,None,0,0x00c3,None)  # no SWITCHDESKTOP
    if not hd:raise c.WinError(c.get_last_error())
    try:
        if c.get_last_error()==183 or _name(u,hd)!=desk or desk==origin['input_desktop']:
            raise RuntimeError("desktop identity collision")
        out=_dir(dest,True)
        si=win32process.STARTUPINFO();si.dwFlags=sp.STARTF_USESHOWWINDOW
        si.wShowWindow=HIDE;si.lpDesktop=origin["station"]+"\\"+desk
        argv=[PY,"-B","-X","utf8",HERE,"--relay",desk,str(out),*python_args]
        hp,ht,pid,_=win32process.CreateProcess(PY,sp.list2cmdline(argv),None,None,
                                             False,NO_WINDOW,None,str(ROOT),si)
        win32api.CloseHandle(ht)
        return dict(process=hp,desktop=hd,pid=pid,path=out)
    except BaseException:
        u.CloseDesktop(hd);raise


def wait(ticket, milliseconds=0):
    """None means still running. Actual exit and output must survive, even nonzero."""
    import win32api,win32event,win32process
    h=ticket['process'];v=win32event.WaitForSingleObject(h,milliseconds)
    if v==258:return None
    if v!=0:raise RuntimeError("unverified wait result "+str(v))
    try:
        exitcode=win32process.GetExitCodeProcess(h)
        record=json.loads((ticket['path']/'result.json').read_text('utf8'))
        if record['exit']!=exitcode:raise RuntimeError("original exit mismatch")
        return record
    finally:
        win32api.CloseHandle(h);_win()[0].CloseDesktop(ticket['desktop'])
        ticket['process']=None


def _relay(expected,dest,args):
    out=_dir(dest,False);rc=125;record={}
    with (out/"stdout.log").open("xb") as so,(out/"stderr.log").open("xb") as se:
        try:
            s=_private(expected);record["relay"]=s
            env=dict(os.environ,FPG_EXPECTED_QUIET_DESKTOP=expected)
            cmd=[PY,"-B","-X","utf8",*args]
            with sp.Popen(cmd,cwd=ROOT,env=env,stdin=sp.DEVNULL,stdout=so,stderr=se,**hidden()) as p:
                record["command_pid"]=p.pid;rc=p.wait()
        except Exception as exc:
            se.write((str(exc)+"\n").encode("utf8","replace"))
    record.update(exit=rc,stdout_bytes=(out/"stdout.log").stat().st_size,
                  stderr_bytes=(out/"stderr.log").stat().st_size)
    with (out/"result.json").open("x",encoding="utf8") as o:json.dump(record,o)
    return rc


if __name__=="__main__" and len(sys.argv)>=5 and sys.argv[1]=="--relay":
    sys.exit(_relay(sys.argv[2],sys.argv[3],sys.argv[4:]))
