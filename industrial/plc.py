"""LenaOS Industrial flavour prototype: soft-PLC scan engine.
Deterministic scan: read inputs -> execute program -> write outputs.
Tag DB, Structured Text subset, ladder subset, function blocks
(TON timer, CTU counter, R_TRIG), watchdog, scan-time stats.
Stdlib only. NOT certified, NOT safety-rated. Prototype for Pi/F64 sim.
"""
import re, time, statistics

class TagDB:
    def __init__(self):
        self.tags={}   # name -> dict(value,type,io,addr,quality)
    def define(self,name,typ='BOOL',io='memory',addr=None,init=None):
        self.tags[name]=dict(value=init if init is not None else (False if typ=='BOOL' else 0),
                             type=typ,io=io,addr=addr,quality='good')
    def get(self,name): return self.tags[name]['value']
    def set(self,name,v): self.tags[name]['value']=v
    def snapshot(self): return {k:dict(v) for k,v in self.tags.items()}

# ---- Structured Text subset ----
# Statements: name := expr;  IF expr THEN .. ELSIF .. ELSE .. END_IF;
# Expressions: AND OR NOT, comparisons, + - * /, parentheses, literals, tags.
TOKEN=re.compile(r"\s*(?:(?P<num>\d+\.\d+|\d+)|(?P<id>[A-Za-z_][A-Za-z0-9_]*)|(?P<op>:=|<=|>=|<>|[()+\-*/<>=;]))")
def tokenize(s):
    out=[]; i=0
    while i<len(s):
        if s[i].isspace(): i+=1; continue
        if s[i:].startswith('(*'):
            j=s.index('*)',i); i=j+2; continue
        m=TOKEN.match(s,i)
        if not m: raise SyntaxError(f"ST: bad char at {s[i:i+12]!r}")
        i=m.end()
        if m.group('num'): out.append(('num',float(m.group('num')) if '.' in m.group('num') else int(m.group('num'))))
        elif m.group('id'): out.append(('id',m.group('id').upper()))
        else: out.append(('op',m.group('op')))
    return out

class ST:
    """Compile once to AST, execute each scan against TagDB. Case-insensitive tags."""
    def __init__(self,src,db):
        self.db=db; self.toks=tokenize(src); self.i=0; self.prog=self._block(())
        if self.i<len(self.toks): raise SyntaxError("ST: trailing tokens")
    def _peek(self): return self.toks[self.i] if self.i<len(self.toks) else (None,None)
    def _next(self): t=self._peek(); self.i+=1; return t
    def _expect(self,val):
        t=self._next()
        if t[1]!=val: raise SyntaxError(f"ST: expected {val} got {t}")
    def _block(self,stops):
        stmts=[]
        while self.i<len(self.toks) and self._peek()[1] not in stops:
            stmts.append(self._stmt())
        return stmts
    def _stmt(self):
        t=self._peek()
        if t==('id','IF'):
            self._next(); cond=self._expr(); self._expect('THEN')
            arms=[(cond,self._block(('ELSIF','ELSE','END_IF')))]
            while self._peek()==('id','ELSIF'):
                self._next(); c=self._expr(); self._expect('THEN')
                arms.append((c,self._block(('ELSIF','ELSE','END_IF'))))
            els=[]
            if self._peek()==('id','ELSE'):
                self._next(); els=self._block(('END_IF',))
            self._expect('END_IF'); self._expect(';')
            return ('if',arms,els)
        name=self._next()
        if name[0]!='id': raise SyntaxError(f"ST: expected tag got {name}")
        self._expect(':='); e=self._expr(); self._expect(';')
        return ('assign',name[1],e)
    def _expr(self): return self._or()
    def _or(self):
        n=self._and()
        while self._peek()==('id','OR'): self._next(); n=('or',n,self._and())
        return n
    def _and(self):
        n=self._cmp()
        while self._peek()==('id','AND'): self._next(); n=('and',n,self._cmp())
        return n
    def _cmp(self):
        n=self._add()
        if self._peek()[1] in ('<','>','<=','>=','=','<>'):
            op=self._next()[1]; n=('cmp',op,n,self._add())
        return n
    def _add(self):
        n=self._mul()
        while self._peek()[1] in ('+','-'):
            op=self._next()[1]; n=('bin',op,n,self._mul())
        return n
    def _mul(self):
        n=self._unary()
        while self._peek()[1] in ('*','/'):
            op=self._next()[1]; n=('bin',op,n,self._unary())
        return n
    def _unary(self):
        if self._peek()==('id','NOT'): self._next(); return ('not',self._unary())
        if self._peek()[1]=='-': self._next(); return ('neg',self._unary())
        return self._atom()
    def _atom(self):
        t=self._next()
        if t[0]=='num': return ('lit',t[1])
        if t==('id','TRUE'): return ('lit',True)
        if t==('id','FALSE'): return ('lit',False)
        if t[1]=='(':
            e=self._expr(); self._expect(')'); return e
        if t[0]=='id': return ('tag',t[1])
        raise SyntaxError(f"ST: unexpected {t}")
    def _eval(self,n):
        k=n[0]
        if k=='lit': return n[1]
        if k=='tag': return self.db.get(n[1])
        if k=='not': return not self._eval(n[1])
        if k=='neg': return -self._eval(n[1])
        if k=='and': return bool(self._eval(n[1])) and bool(self._eval(n[2]))
        if k=='or': return bool(self._eval(n[1])) or bool(self._eval(n[2]))
        if k=='cmp':
            a,b=self._eval(n[2]),self._eval(n[3])
            return {'<':a<b,'>':a>b,'<=':a<=b,'>=':a>=b,'=':a==b,'<>':a!=b}[n[1]]
        if k=='bin':
            a,b=self._eval(n[2]),self._eval(n[3])
            return {'+':a+b,'-':a-b,'*':a*b,'/':a/b if b else 0}[n[1]]
        raise ValueError(k)
    def run(self,stmts=None):
        for s in (self.prog if stmts is None else stmts):
            if s[0]=='assign': self.db.set(s[1],self._eval(s[2]))
            else:
                for cond,body in s[1]:
                    if self._eval(cond): self.run(body); break
                else: self.run(s[2])

# ---- Ladder subset ----
class Ladder:
    """Rungs: list of (contacts, coil). Contact = (tag, normally_closed).
    Contacts in a rung are series (AND); parallel branches = list of lists (OR)."""
    def __init__(self,rungs,db): self.rungs=rungs; self.db=db
    def run(self):
        for branches,coil in self.rungs:
            power=any(all(bool(self.db.get(t))!=nc for t,nc in branch) for branch in branches)
            self.db.set(coil,power)

# ---- Function blocks ----
class TON:  # on-delay timer, preset in scans
    def __init__(self,preset): self.pt=preset; self.et=0; self.q=False
    def __call__(self,in_):
        self.et=self.et+1 if in_ else 0
        self.q=self.et>=self.pt
        return self.q
class CTU:  # count up, rising edge
    def __init__(self,preset): self.pv=preset; self.cv=0; self.q=False; self._prev=False
    def __call__(self,cu,reset=False):
        if reset: self.cv=0
        elif cu and not self._prev: self.cv+=1
        self._prev=bool(cu); self.q=self.cv>=self.pv
        return self.q
class R_TRIG:
    def __init__(self): self._prev=False
    def __call__(self,in_):
        q=bool(in_) and not self._prev; self._prev=bool(in_); return q

# ---- Scan engine ----
class PLC:
    def __init__(self,db,scan_ms=10,watchdog_ms=50):
        self.db=db; self.scan_ms=scan_ms; self.watchdog_ms=watchdog_ms
        self.programs=[]; self.inputs={}; self.outputs={}
        self.scan_count=0; self.times=[]; self.watchdog_trips=0; self.fault=None
    def add(self,prog): self.programs.append(prog)
    def bind_input(self,tag,fn): self.inputs[tag]=fn
    def bind_output(self,tag,fn): self.outputs[tag]=fn
    def scan(self):
        t0=time.perf_counter()
        try:
            for tag,fn in self.inputs.items(): self.db.set(tag,fn())   # read inputs
            for p in self.programs: p.run()                            # execute
            for tag,fn in self.outputs.items(): fn(self.db.get(tag))   # write outputs
        except Exception as e:
            self.fault=f"{type(e).__name__}: {e}"; raise
        dt=(time.perf_counter()-t0)*1000
        self.times.append(dt); self.scan_count+=1
        if dt>self.watchdog_ms: self.watchdog_trips+=1
        return dt
    def run_scans(self,n):
        for _ in range(n): self.scan()
    def stats(self):
        return dict(scans=self.scan_count,mean_ms=round(statistics.mean(self.times),3),
                    max_ms=round(max(self.times),3),watchdog_trips=self.watchdog_trips,
                    fault=self.fault)

def demo():
    """Tank fill: level sensor, pump, high/low interlocks, alarm timer."""
    db=TagDB()
    for n,t,io in [('LEVEL','REAL','input'),('START','BOOL','input'),('STOP','BOOL','input'),
                   ('PUMP','BOOL','output'),('ALARM','BOOL','output'),
                   ('RUNNING','BOOL','memory'),('HIGH','BOOL','memory')]:
        db.define(n,t,io)
    db.set('LEVEL',20.0); db.set('START',True)
    st=ST("""
      HIGH := LEVEL >= 90.0;
      IF STOP OR HIGH THEN RUNNING := FALSE;
      ELSIF START THEN RUNNING := TRUE; END_IF;
      PUMP := RUNNING AND NOT HIGH;
      ALARM := LEVEL >= 95.0;
    """,db)
    plc=PLC(db); plc.add(st)
    out=[]
    plc.bind_output('PUMP',lambda v: out.append(v))
    for i in range(30):
        plc.scan()
        if db.get('PUMP'): db.set('LEVEL',db.get('LEVEL')+3.0)
    print("tank demo: level",db.get('LEVEL'),"pump",db.get('PUMP'),"alarm",db.get('ALARM'),plc.stats())
    assert db.get('PUMP') is False and db.get('LEVEL')>=90.0
    print("ALL PLC DEMOS PASS")
    return plc

if __name__=='__main__': demo()
