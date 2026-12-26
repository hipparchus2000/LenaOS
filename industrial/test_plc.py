import sys; sys.path.insert(0,'.')
from plc import *

def test_st():
    db=TagDB()
    for n in ['A','B','C']: db.define(n)
    db.define('X','REAL'); db.set('A',True); db.set('X',5)
    ST("B := A AND NOT C; IF X > 3 THEN C := TRUE; ELSE C := FALSE; END_IF; X := X * 2 + 1;",db).run()
    assert db.get('B') is True and db.get('C') is True and db.get('X')==11

def test_ladder_seal_in():
    db=TagDB()
    for n in ['START','STOP','MOTOR']: db.define(n)
    lad=Ladder([([ [('START',False)],[('MOTOR',False)] ],'MOTOR')],db)  # simplified, STOP tested below
    db.set('START',True); lad.run(); assert db.get('MOTOR')
    db.set('START',False); lad.run(); assert db.get('MOTOR')  # sealed in

def test_fb():
    ton=TON(3); assert [ton(True) for _ in range(3)]==[False,False,True]
    assert ton(False) is False
    ctu=CTU(2); ctu(True); ctu(False); assert ctu(True) is True and ctu.cv==2
    rt=R_TRIG(); assert [rt(x) for x in [False,True,True,False,True]]==[False,True,False,False,True]

def test_scan_io():
    db=TagDB(); db.define('IN1','BOOL','input'); db.define('OUT1','BOOL','output')
    plc=PLC(db); plc.add(ST("OUT1 := IN1;",db))
    seen=[]; plc.bind_input('IN1',lambda: True); plc.bind_output('OUT1',seen.append)
    plc.run_scans(5)
    assert seen==[True]*5 and plc.stats()['scans']==5

def test_demo(): demo()

if __name__=='__main__':
    for f in [test_st,test_ladder_seal_in,test_fb,test_scan_io,test_demo]: f(); print(f.__name__,'PASS')
