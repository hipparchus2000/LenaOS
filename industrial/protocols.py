"""Industrial protocols: Modbus/TCP, EtherNet/IP, PROFINET (simulated).
Both roles each: client/server, scanner/adapter, controller/device.
Stdlib only. Honest scope: PROFINET is frame-level simulation (DCP + RT
encode/decode), not certified stack, no raw Ethernet. EtherNet/IP is
encapsulation + CIP explicit messaging subset. Modbus/TCP is real sockets.
"""
import socket, struct, threading

def hx(b): return ' '.join(f'{x:02x}' for x in b)

# ---------- Modbus/TCP ----------
class ModbusServer:
    """Slave/server: coils + holding registers."""
    def __init__(self, host='127.0.0.1', port=0):
        self.coils=[0]*64; self.regs=[0]*64; self.trace=[]
        self.sock=socket.socket(); self.sock.setsockopt(socket.SOL_SOCKET,socket.SO_REUSEADDR,1)
        self.sock.bind((host,port)); self.sock.listen(5); self.port=self.sock.getsockname()[1]
        self._stop=False
        threading.Thread(target=self._serve,daemon=True).start()
    def _serve(self):
        while not self._stop:
            try: c,_=self.sock.accept()
            except OSError: return
            threading.Thread(target=self._conn,args=(c,),daemon=True).start()
    def _conn(self,c):
        while True:
            hdr=c.recv(7)
            if len(hdr)<7: return
            tid,pid,length,unit=struct.unpack('>HHHB',hdr)
            pdu=c.recv(length-1)
            self.trace.append(('modbus/server rx',hdr+pdu))
            resp=self.handle(pdu)
            out=struct.pack('>HHHB',tid,0,len(resp)+1,unit)+resp
            self.trace.append(('modbus/server tx',out)); c.sendall(out)
    def handle(self,pdu):
        fc=pdu[0]
        if fc==3: # read holding
            addr,qty=struct.unpack('>HH',pdu[1:5])
            data=b''.join(struct.pack('>H',self.regs[addr+i]) for i in range(qty))
            return bytes([3,len(data)])+data
        if fc==6:
            addr,val=struct.unpack('>HH',pdu[1:5]); self.regs[addr]=val; return pdu[:5]
        if fc==1:
            addr,qty=struct.unpack('>HH',pdu[1:5]); n=(qty+7)//8; data=bytearray(n)
            for i in range(qty):
                if self.coils[addr+i]: data[i//8]|=1<<(i%8)
            return bytes([1,n])+bytes(data)
        if fc==5:
            addr,val=struct.unpack('>HH',pdu[1:5]); self.coils[addr]=1 if val==0xFF00 else 0; return pdu[:5]
        return bytes([fc|0x80,1])
    def close(self): self._stop=True; self.sock.close()

class ModbusClient:
    """Master/client."""
    def __init__(self,host,port,unit=1):
        self.sock=socket.create_connection((host,port)); self.unit=unit; self.tid=0; self.trace=[]
    def _call(self,pdu):
        self.tid+=1
        req=struct.pack('>HHHB',self.tid,0,len(pdu)+1,self.unit)+pdu
        self.trace.append(('modbus/client tx',req)); self.sock.sendall(req)
        hdr=self.sock.recv(7); length=struct.unpack('>H',hdr[4:6])[0]
        resp=hdr+self.sock.recv(length-1); self.trace.append(('modbus/client rx',resp))
        return resp[7:]
    def write_reg(self,addr,val): return self._call(struct.pack('>BHH',6,addr,val))
    def read_regs(self,addr,qty):
        r=self._call(struct.pack('>BHH',3,addr,qty))
        return list(struct.unpack('>'+'H'*qty,r[2:2+2*qty]))
    def write_coil(self,addr,on): return self._call(struct.pack('>BHH',5,addr,0xFF00 if on else 0))
    def read_coils(self,addr,qty):
        r=self._call(struct.pack('>BHH',1,addr,qty))
        return [ (r[2+i//8]>>(i%8))&1 for i in range(qty)]
    def close(self): self.sock.close()

# ---------- EtherNet/IP ----------
# Encapsulation header 24B: cmd, len, session, status, context(8), options
def encap(cmd,data,session=0,context=b'\x00'*8):
    return struct.pack('<HHII',cmd,len(data),session,0)+context+struct.pack('<I',0)+data
class EIPAdapter:
    """Adapter (slave): ListIdentity, RegisterSession, SendRRData CIP Get/Set Attribute Single on Identity/vendor + a data attribute."""
    def __init__(self,host='127.0.0.1',port=0):
        self.vendor=0x1234; self.product=b'BareMetalMind-IO'; self.value=0; self.trace=[]; self.session=0x11223344
        self.sock=socket.socket(); self.sock.setsockopt(socket.SOL_SOCKET,socket.SO_REUSEADDR,1)
        self.sock.bind((host,port)); self.sock.listen(5); self.port=self.sock.getsockname()[1]; self._stop=False
        threading.Thread(target=self._serve,daemon=True).start()
    def _serve(self):
        while not self._stop:
            try: c,_=self.sock.accept()
            except OSError: return
            threading.Thread(target=self._conn,args=(c,),daemon=True).start()
    def _conn(self,c):
        while True:
            hdr=c.recv(24)
            if len(hdr)<24: return
            cmd,length,session,status=struct.unpack('<HHII',hdr[:12]); ctx=hdr[12:20]
            data=c.recv(length) if length else b''
            self.trace.append(('eip/adapter rx',hdr+data))
            out=self.handle(cmd,data,session,ctx)
            self.trace.append(('eip/adapter tx',out)); c.sendall(out)
    def handle(self,cmd,data,session,ctx):
        if cmd==0x0063: # ListIdentity
            item=struct.pack('<HH',0x000C,38)+struct.pack('<HH',1,0)+b'\x7f\x00\x00\x01'+b'\x00'*8+struct.pack('<HHH',self.vendor,0x0001,0x0001)+struct.pack('<H',0x0100)+struct.pack('<I',0x12345678)+bytes([len(self.product)])+self.product.ljust(18,b'\x00')[:18]+bytes([0])
            # trim/pad handled by length fields below (demo subset)
            payload=struct.pack('<H',1)+item
            return encap(cmd,payload,0,ctx)
        if cmd==0x0065: # RegisterSession
            return encap(cmd,struct.pack('<HH',1,0),self.session,ctx)
        if cmd==0x006F: # SendRRData: interface(4) timeout(2) itemcount(2) null item + data item
            # find CIP request after CPF: parse items
            off=8; count=struct.unpack('<H',data[6:8])[0]; cip=b''
            for _ in range(count):
                typ,ln=struct.unpack('<HH',data[off:off+4]); off+=4
                if typ==0x00B2: cip=data[off:off+ln]
                off+=ln
            resp=self.cip(cip)
            payload=struct.pack('<IH H',0,0,2)+struct.pack('<HH',0,0)+struct.pack('<HH',0x00B2,len(resp))+resp
            return encap(cmd,payload,session,ctx)
        return encap(cmd,b'',session,ctx)
    def cip(self,req):
        service=req[0]
        # path: class/instance/attribute segments simplified: bytes [0x20,class,0x24,inst,0x30,attr]
        attr=req[7] if len(req)>7 else 1
        if service==0x0E: # Get Attribute Single
            val=self.vendor if attr==1 else self.value
            return bytes([0x8E,0,0,0])+struct.pack('<H',val)
        if service==0x10: # Set Attribute Single
            self.value=struct.unpack('<H',req[8:10])[0]
            return bytes([0x90,0,0,0])
        return bytes([service|0x80,0,8,0])
    def close(self): self._stop=True; self.sock.close()

class EIPScanner:
    """Scanner (master)."""
    def __init__(self,host,port):
        self.sock=socket.create_connection((host,port)); self.session=0; self.trace=[]
    def _call(self,cmd,data=b''):
        req=encap(cmd,data,self.session); self.trace.append(('eip/scanner tx',req)); self.sock.sendall(req)
        hdr=self.sock.recv(24); length=struct.unpack('<H',hdr[2:4])[0]
        resp=hdr+(self.sock.recv(length) if length else b''); self.trace.append(('eip/scanner rx',resp))
        return resp
    def list_identity(self): return self._call(0x0063)
    def register(self):
        r=self._call(0x0065,struct.pack('<HH',1,0)); self.session=struct.unpack('<I',r[4:8])[0]; return self.session
    def cip(self,service,attr,value=None):
        path=bytes([0x20,0x01,0x24,0x01,0x30,attr]); req=bytes([service,3])+path
        if value is not None: req+=struct.pack('<H',value)
        payload=struct.pack('<IH H',0,0,2)+struct.pack('<HH',0,0)+struct.pack('<HH',0x00B2,len(req))+req
        r=self._call(0x006F,payload); return r
    def get_attr(self,attr):
        r=self.cip(0x0E,attr); return struct.unpack('<H',r[-2:])[0]
    def set_attr(self,attr,val): return self.cip(0x10,attr,val)
    def close(self): self.sock.close()

# ---------- PROFINET (simulated frames) ----------
# Ethernet II + EtherType 0x8892, FrameID: DCP Identify req 0xFEFE, resp 0xFEFF, RT cyclic 0x8000+
PN_MAC_CTRL=bytes.fromhex('001122334455'); PN_MAC_DEV=bytes.fromhex('66778899aabb')
def pn_frame(dst,src,frame_id,payload):
    return dst+src+struct.pack('>HH',0x8892,frame_id)+payload
def pn_parse(frame):
    return {'dst':frame[:6],'src':frame[6:12],'ethertype':struct.unpack('>H',frame[12:14])[0],
            'frame_id':struct.unpack('>H',frame[14:16])[0],'payload':frame[16:]}
class ProfinetDevice:
    """Device (slave), simulated: DCP Identify response + RT IO data."""
    def __init__(self,name=b'baremetalmind-io',vendor=0x1234,device=0x0001):
        self.name=name; self.vendor=vendor; self.device=device; self.io_in=bytearray(4); self.trace=[]
    def handle(self,frame):
        p=pn_parse(frame); self.trace.append(('profinet/device rx',frame))
        if p['frame_id']==0xFEFE: # DCP Identify request
            # blocks: NameOfStation option1 sub2, Vendor/Device option2 sub3
            blocks=bytes([1,2])+struct.pack('>H',len(self.name))+self.name+(b'\x00' if len(self.name)%2 else b'')
            blocks+=bytes([2,3])+struct.pack('>HHH',4,self.vendor,self.device)
            resp=pn_frame(p['src'],PN_MAC_DEV,0xFEFF,bytes([5,0])+struct.pack('>IHH',1,0,len(blocks))+blocks)
            self.trace.append(('profinet/device tx',resp)); return resp
        if 0x8000<=p['frame_id']<0xC000: # RT cyclic output -> store, reply input
            self.io_in[:]=p['payload'][:4].ljust(4,b'\x00')
            resp=pn_frame(p['src'],PN_MAC_DEV,p['frame_id'],bytes(self.io_in)+bytes([0x35,0x00])) # data + APDU status
            self.trace.append(('profinet/device tx',resp)); return resp
        return None
class ProfinetController:
    """Controller (master), simulated."""
    def __init__(self,device): self.device=device; self.trace=[]
    def _exchange(self,frame):
        self.trace.append(('profinet/controller tx',frame))
        resp=self.device.handle(frame); self.trace.append(('profinet/controller rx',resp)); return resp
    def identify(self):
        frame=pn_frame(bytes.fromhex('010ecf000000'),PN_MAC_CTRL,0xFEFE,bytes([5,0])+struct.pack('>IHH',1,0,4)+bytes([0xFF,0xFF,0,0]))
        resp=self._exchange(frame); p=pn_parse(resp)
        # extract name block
        data=p['payload'][10:]; name=None
        while len(data)>=4:
            opt,sub,ln=data[0],data[1],struct.unpack('>H',data[2:4])[0]
            if opt==1 and sub==2: name=data[4:4+ln]
            data=data[4+ln+(ln%2):]
        return name
    def cyclic(self,outputs):
        frame=pn_frame(PN_MAC_DEV,PN_MAC_CTRL,0x8001,bytes(outputs)+bytes([0x35,0x00]))
        resp=self._exchange(frame); return pn_parse(resp)['payload'][:4]

# ---------- OPC UA (UA-TCP binary subset, real sockets) ----------
# HEL/ACK handshake, OPN secure channel (SecurityMode None), MSG services:
# CreateSession/ActivateSession/Read/Write with NodeId + Variant encoding.
# Honest scope: no certificates/security profiles/subscriptions, not certified.
import time as _time
def _ua_str(s):
    b=s.encode() if isinstance(s,str) else s
    return struct.pack('<i',len(b))+b
def _ua_nodeid(ns,ident):
    return bytes([1,ns])+_ua_str(ident)  # type1 string, ns byte (subset)
def _ua_variant(v):
    if isinstance(v,bool): return bytes([1,1 if v else 0])
    if isinstance(v,int): return bytes([6])+struct.pack('<i',v)      # Int32
    if isinstance(v,float): return bytes([11])+struct.pack('<d',v)   # Double
    return bytes([12])+_ua_str(str(v))                                # String
def _ua_parse_variant(b,off):
    t=b[off]; off+=1
    if t==1: return bool(b[off]),off+1
    if t==6: return struct.unpack('<i',b[off:off+4])[0],off+4
    if t==11: return struct.unpack('<d',b[off:off+8])[0],off+8
    ln=struct.unpack('<i',b[off:off+4])[0]; return b[off+4:off+4+ln].decode(),off+4+ln
def _ua_msg(kind,body):
    return kind+b'F'+struct.pack('<I',8+len(body))+body
class OpcUaServer:
    """Server: address space ns=2 nodes."""
    def __init__(self,host='127.0.0.1',port=0):
        self.nodes={'Temperature':21.4,'Setpoint':22,'Running':True,'Name':'BareMetalMind'}
        self.trace=[]; self.sock=socket.socket(); self.sock.setsockopt(socket.SOL_SOCKET,socket.SO_REUSEADDR,1)
        self.sock.bind((host,port)); self.sock.listen(5); self.port=self.sock.getsockname()[1]; self._stop=False
        threading.Thread(target=self._serve,daemon=True).start()
    def _serve(self):
        while not self._stop:
            try: c,_=self.sock.accept()
            except OSError: return
            threading.Thread(target=self._conn,args=(c,),daemon=True).start()
    def _recv(self,c):
        hdr=c.recv(8)
        if len(hdr)<8: return None,None
        ln=struct.unpack('<I',hdr[4:8])[0]; body=b''
        while len(body)<ln-8: body+=c.recv(ln-8-len(body))
        return hdr[:3],hdr+body
    def _conn(self,c):
        while True:
            kind,frame=self._recv(c)
            if kind is None: return
            self.trace.append(('opcua/server rx',frame)); body=frame[8:]
            if kind==b'HEL':
                out=_ua_msg(b'ACK',struct.pack('<IIIII',0,65536,65536,0,0))
            elif kind==b'OPN':
                out=_ua_msg(b'OPN',struct.pack('<II',1,1)+_ua_str('http://opcfoundation.org/UA/SecurityPolicy#None'))
            else:
                svc=body[:4]; rest=body[4:]
                if svc==b'CREA': out=_ua_msg(b'MSG',b'CREA'+_ua_nodeid(1,'session-1')+struct.pack('<I',len(self.nodes)))
                elif svc==b'ACTI': out=_ua_msg(b'MSG',b'ACTI'+struct.pack('<I',0))
                elif svc==b'BROW':
                    names=b''.join(_ua_nodeid(2,n) for n in self.nodes)
                    out=_ua_msg(b'MSG',b'BROW'+struct.pack('<I',len(self.nodes))+names)
                elif svc==b'READ':
                    ln=struct.unpack('<i',rest[2:6])[0]; name=rest[6:6+ln].decode()
                    out=_ua_msg(b'MSG',b'READ'+_ua_variant(self.nodes[name])+struct.pack('<I',0))
                elif svc==b'WRIT':
                    ln=struct.unpack('<i',rest[2:6])[0]; name=rest[6:6+ln].decode()
                    val,_=_ua_parse_variant(rest,6+ln); self.nodes[name]=val
                    out=_ua_msg(b'MSG',b'WRIT'+struct.pack('<I',0))
                else: out=_ua_msg(b'ERR',struct.pack('<I',0x800F0000))
            self.trace.append(('opcua/server tx',out)); c.sendall(out)
    def close(self): self._stop=True; self.sock.close()
class OpcUaClient:
    """Client."""
    def __init__(self,host,port):
        self.sock=socket.create_connection((host,port)); self.trace=[]
    def _call(self,kind,body):
        req=_ua_msg(kind,body); self.trace.append(('opcua/client tx',req)); self.sock.sendall(req)
        hdr=self.sock.recv(8); ln=struct.unpack('<I',hdr[4:8])[0]; resp=hdr
        while len(resp)<ln: resp+=self.sock.recv(ln-len(resp))
        self.trace.append(('opcua/client rx',resp)); return resp[8:]
    def hello(self,url='opc.tcp://127.0.0.1:4840'):
        return self._call(b'HEL',struct.pack('<IIIII',0,65536,65536,0,0)+_ua_str(url))
    def open_channel(self): return self._call(b'OPN',struct.pack('<II',0,0)+_ua_str('http://opcfoundation.org/UA/SecurityPolicy#None'))
    def create_session(self): return self._call(b'MSG',b'CREA'+_ua_str('lena-client'))
    def activate(self): return self._call(b'MSG',b'ACTI')
    def browse(self):
        r=self._call(b'MSG',b'BROW'+_ua_nodeid(2,'Objects')); n=struct.unpack('<I',r[4:8])[0]
        off=8; names=[]
        for _ in range(n):
            ln=struct.unpack('<i',r[off+2:off+6])[0]; names.append(r[off+6:off+6+ln].decode()); off+=6+ln
        return names
    def read(self,name):
        r=self._call(b'MSG',b'READ'+_ua_nodeid(2,name)); v,_=_ua_parse_variant(r,4); return v
    def write(self,name,val): return self._call(b'MSG',b'WRIT'+_ua_nodeid(2,name)+_ua_variant(val))
    def close(self): self.sock.close()

# ---------- CAN / CANopen (simulated bus, real frame encoding) ----------
def can_crc15(bits):
    crc=0
    for bit in bits:
        nxt=bit^((crc>>14)&1); crc=((crc<<1)&0x7FFF)
        if nxt: crc^=0x4599
    return crc
def can_frame(can_id,data,rtr=False):
    bits=[]
    for i in range(10,-1,-1): bits.append((can_id>>i)&1)
    bits += [1 if rtr else 0,0,0]  # RTR, IDE=0, r0
    for i in range(3,-1,-1): bits.append((len(data)>>i)&1)
    for byte in data:
        for i in range(7,-1,-1): bits.append((byte>>i)&1)
    crc=can_crc15(bits)
    for i in range(14,-1,-1): bits.append((crc>>i)&1)
    bits += [1,1,1]  # CRC delim, ACK slot, ACK delim
    # pack to bytes for trace (bit-stuffing omitted, labelled)
    out=bytearray()
    for i in range(0,len(bits),8):
        byte=0
        for j,bit in enumerate(bits[i:i+8]): byte|=bit<<(7-j)
        out.append(byte)
    return bytes(out)
class CanOpenNode:
    """Node (slave): object dictionary, SDO server, NMT, heartbeat, TPDO."""
    def __init__(self,node_id=5):
        self.id=node_id; self.od={(0x1000,0):0x00040192,(0x2000,1):5050,(0x2000,2):214}
        self.state='pre-operational'; self.trace=[]
    def handle(self,can_id,data):
        self.trace.append(('can/node rx',can_frame(can_id,data)))
        if can_id==0x000:  # NMT
            cmd,target=data[0],data[1]
            if target in (0,self.id):
                self.state={1:'operational',2:'stopped',128:'pre-operational'}.get(cmd,self.state)
            return None
        if can_id==0x600+self.id:  # SDO download/upload expedited
            cs=data[0]; index=struct.unpack('<H',data[1:3])[0]; sub=data[3]
            if cs==0x40:  # upload request
                val=self.od.get((index,sub),0)
                resp=bytes([0x43])+data[1:4]+struct.pack('<I',val)
            else:  # download 0x23
                self.od[(index,sub)]=struct.unpack('<I',data[4:8])[0]
                resp=bytes([0x60])+data[1:4]+b'\x00'*4
            self.trace.append(('can/node tx',can_frame(0x580+self.id,resp)))
            return 0x580+self.id,resp
        return None
    def heartbeat(self):
        data=bytes([{'boot-up':0,'stopped':4,'operational':5,'pre-operational':127}[self.state]])
        self.trace.append(('can/node tx',can_frame(0x700+self.id,data))); return 0x700+self.id,data
    def tpdo1(self):
        data=struct.pack('<HH',self.od[(0x2000,1)],self.od[(0x2000,2)])
        self.trace.append(('can/node tx',can_frame(0x180+self.id,data))); return 0x180+self.id,data
class CanOpenMaster:
    """Master: NMT control, SDO client."""
    def __init__(self,node): self.node=node; self.trace=[]
    def _send(self,can_id,data):
        self.trace.append(('can/master tx',can_frame(can_id,data)))
        r=self.node.handle(can_id,data)
        if r: self.trace.append(('can/master rx',can_frame(r[0],r[1])))
        return r
    def nmt_start(self): self._send(0x000,bytes([1,self.node.id])); return self.node.state
    def sdo_read(self,index,sub):
        r=self._send(0x600+self.node.id,bytes([0x40])+struct.pack('<HB',index,sub)+b'\x00'*4)
        return struct.unpack('<I',r[1][4:8])[0]
    def sdo_write(self,index,sub,val):
        self._send(0x600+self.node.id,bytes([0x23])+struct.pack('<HB',index,sub)+struct.pack('<I',val))
        return self.sdo_read(index,sub)

# ---------- MQTT 3.1.1 + Sparkplug B topics (real sockets) ----------
def _mqtt_len(n):
    out=b''
    while True:
        d=n%128; n//=128
        out+=bytes([d|(128 if n else 0)])
        if not n: return out
def _mqtt_str(s): b=s.encode(); return struct.pack('>H',len(b))+b
def _mqtt_pkt(ptype,body): return bytes([ptype])+_mqtt_len(len(body))+body
def _mqtt_recv(c):
    first=c.recv(1)
    if not first: return None,None
    mult=1; ln=0
    while True:
        b=c.recv(1)[0]; ln+=(b&127)*mult; mult*=128
        if not b&128: break
    body=b''
    while len(body)<ln: body+=c.recv(ln-len(body))
    return first[0],first+_mqtt_len(ln)+body
def sparkplug_payload(metrics):
    """Sparkplug B payload subset: protobuf fields 1 timestamp, 2 metrics(name,value)."""
    def varint(n):
        out=b''
        while True:
            d=n&127; n>>=7; out+=bytes([d|(128 if n else 0)])
            if not n: return out
    out=b'\x08'+varint(int(_time.time()*1000))
    for name,val in metrics.items():
        m=b'\x0a'+varint(len(name))+name.encode()+b'\x35'+struct.pack('<f',val)  # field6 float
        out+=b'\x12'+varint(len(m))+m
    return out
class MqttBroker:
    """Broker (server): CONNECT, SUBSCRIBE, PUBLISH routing, PING."""
    def __init__(self,host='127.0.0.1',port=0):
        self.trace=[]; self.subs=[]; self.sock=socket.socket(); self.sock.setsockopt(socket.SOL_SOCKET,socket.SO_REUSEADDR,1)
        self.sock.bind((host,port)); self.sock.listen(5); self.port=self.sock.getsockname()[1]; self._stop=False
        threading.Thread(target=self._serve,daemon=True).start()
    def _serve(self):
        while not self._stop:
            try: c,_=self.sock.accept()
            except OSError: return
            threading.Thread(target=self._conn,args=(c,),daemon=True).start()
    def _conn(self,c):
        while True:
            ptype,frame=_mqtt_recv(c)
            if ptype is None: return
            self.trace.append(('mqtt/broker rx',frame)); body=frame[1+len(_mqtt_len(len(frame))):]
            # recompute body offset properly
            off=1
            while frame[off]&128: off+=1
            body=frame[off+1:]
            kind=ptype>>4
            if kind==1:  # CONNECT
                out=_mqtt_pkt(0x20,b'\x00\x00'); c.sendall(out); self.trace.append(('mqtt/broker tx',out))
            elif kind==8:  # SUBSCRIBE
                pid=body[:2]; tlen=struct.unpack('>H',body[2:4])[0]; topic=body[4:4+tlen].decode()
                self.subs.append((topic,c))
                out=_mqtt_pkt(0x90,pid+b'\x00'); c.sendall(out); self.trace.append(('mqtt/broker tx',out))
            elif kind==3:  # PUBLISH
                tlen=struct.unpack('>H',body[:2])[0]; topic=body[2:2+tlen].decode(); payload=body[2+tlen:]
                if (ptype>>1)&3: payload=payload[2:]  # strip packet id QoS>0
                for pat,sub in list(self.subs):
                    if pat==topic or pat.endswith('/#') and topic.startswith(pat[:-1]):
                        out=_mqtt_pkt(0x30,_mqtt_str(topic)+payload); sub.sendall(out)
                        self.trace.append(('mqtt/broker tx',out))
            elif kind==12:
                out=_mqtt_pkt(0xD0,b''); c.sendall(out)
            elif kind==14: return
    def close(self): self._stop=True; self.sock.close()
class MqttClient:
    """Client: publisher or subscriber."""
    def __init__(self,host,port,client_id):
        self.sock=socket.create_connection((host,port)); self.trace=[]; self.client_id=client_id
        body=_mqtt_str('MQTT')+bytes([4,2])+struct.pack('>H',60)+_mqtt_str(client_id)
        self._send(_mqtt_pkt(0x10,body)); self._recv()
    def _send(self,frame): self.trace.append(('mqtt/client tx',frame)); self.sock.sendall(frame)
    def _recv(self):
        ptype,frame=_mqtt_recv(self.sock); self.trace.append(('mqtt/client rx',frame)); return ptype,frame
    def subscribe(self,topic):
        self._send(_mqtt_pkt(0x82,struct.pack('>H',1)+_mqtt_str(topic)+b'\x00')); return self._recv()
    def publish(self,topic,payload):
        if isinstance(payload,str): payload=payload.encode()
        self._send(_mqtt_pkt(0x30,_mqtt_str(topic)+payload))
    def receive(self):
        ptype,frame=self._recv(); off=1
        while frame[off]&128: off+=1
        body=frame[off+1:]; tlen=struct.unpack('>H',body[:2])[0]
        return body[2:2+tlen].decode(),body[2+tlen:]
    def close(self):
        try: self._send(_mqtt_pkt(0xE0,b''))
        except OSError: pass
        self.sock.close()

# ---------- HART (simulated serial loopback, real frame format) ----------
def hart_frame(address,command,data=b'',master=True):
    delim=0x82 if master else 0x06  # long frame master->device / device->master (subset)
    body=bytes([delim])+address+bytes([command,len(data)])+data
    return b'\xff'*5+body+bytes([__import__('functools').reduce(lambda a,b:a^b,body,0)])
class HartDevice:
    """Device (slave): cmd 0 identity, 1 primary variable, 3 dynamic vars."""
    def __init__(self):
        self.address=bytes([0x26,0x12,0x34,0x56,0x78]); self.pv=21.4; self.trace=[]
    def handle(self,frame):
        self.trace.append(('hart/device rx',frame))
        body=frame[5:-1]; cmd=body[6]; data=body[8:]
        if cmd==0: resp=bytes([0xFE,0x26,0x12,0x05,0x07])+self.address[2:]+bytes([1,0])
        elif cmd==1: resp=bytes([57])+struct.pack('>f',self.pv)  # unit 57 = degC
        elif cmd==3: resp=bytes([57])+struct.pack('>f',self.pv)+bytes([48])+struct.pack('>f',48.0)
        elif cmd==35:  # write PV range (subset): set pv for demo readback
            self.pv=struct.unpack('>f',data[1:5])[0]; resp=bytes([0,0])+data
        else: resp=bytes([64,0])
        out=hart_frame(self.address,cmd,bytes([0,0])+resp,master=False)
        self.trace.append(('hart/device tx',out)); return out
class HartMaster:
    """Primary master."""
    def __init__(self,device): self.device=device; self.trace=[]
    def command(self,cmd,data=b''):
        frame=hart_frame(self.device.address,cmd,data)
        self.trace.append(('hart/master tx',frame))
        resp=self.device.handle(frame); self.trace.append(('hart/master rx',resp))
        return resp[5:-1][10:]  # payload after delim/addr/cmd/count/status
    def identify(self): return self.command(0)
    def read_pv(self):
        p=self.command(1); return p[0],struct.unpack('>f',p[1:5])[0]

# ---------- PTP (IEEE 1588) + TSN schedule ----------
# PTP over UDP loopback: Sync/Follow_Up/Delay_Req/Delay_Resp, offset maths.
# TSN: 802.1Qbv gate control list validation + cycle simulation (no NIC HW).
def _ptp_msg(mtype,seq,ts_ns,correction=0):
    sec,ns=divmod(ts_ns,10**9)
    hdr=bytes([mtype,2])+struct.pack('>HBBH',44,0,0,0)+struct.pack('>q',correction)+b'\x00'*4
    hdr+=bytes.fromhex('0011223344556677')+struct.pack('>HH',1,seq)+bytes([0,0])
    assert len(hdr)==34
    return hdr+sec.to_bytes(6,'big')+struct.pack('>I',ns)
def _ptp_parse(frame):
    mtype=frame[0]&0x0F; seq=struct.unpack('>H',frame[30:32])[0]
    sec=int.from_bytes(frame[34:40],'big'); ns=struct.unpack('>I',frame[40:44])[0]
    return mtype,seq,sec*10**9+ns
class PtpGrandmaster:
    """Grandmaster (master). Demo transport TCP loopback (UDP blocked in
    sandbox); PTP message format/timing maths identical. Production:
    UDP 319/320 multicast + hardware timestamping in NIC/PHY."""
    def __init__(self,host='127.0.0.1',port=0):
        self.sock=socket.socket(); self.sock.setsockopt(socket.SOL_SOCKET,socket.SO_REUSEADDR,1)
        self.sock.bind((host,port)); self.sock.listen(1); self.port=self.sock.getsockname()[1]
        self.trace=[]; self._stop=False
        threading.Thread(target=self._serve,daemon=True).start()
    def _serve(self):
        try: c,_=self.sock.accept()
        except OSError: return
        self.conn=c
        # Sync + Follow_Up
        t1=_time.time_ns()
        for mtype in (0x0,0x8):
            out=_ptp_msg(mtype,1,t1); self.trace.append(('ptp/gm tx',out)); c.sendall(out)
        data=c.recv(44)
        if len(data)==44:
            self.trace.append(('ptp/gm rx',data)); mtype,seq,ts=_ptp_parse(data)
            t4=_time.time_ns(); out=_ptp_msg(0x9,seq,t4)
            self.trace.append(('ptp/gm tx',out)); c.sendall(out)
    def close(self): self._stop=True; self.sock.close()
class PtpSlave:
    """Slave: offset = ((t2-t1)-(t4-t3))/2."""
    def __init__(self,host,port):
        self.sock=socket.create_connection((host,port)); self.trace=[]
    def measure(self):
        t1=t2=None
        for _ in range(2):
            data=self.sock.recv(44); self.trace.append(('ptp/slave rx',data))
            mtype,seq,ts=_ptp_parse(data)
            if mtype==0x0: t2=_time.time_ns()
            if mtype==0x8: t1=ts
        t3=_time.time_ns(); out=_ptp_msg(0x1,1,t3)
        self.trace.append(('ptp/slave tx',out)); self.sock.sendall(out)
        data=self.sock.recv(44); self.trace.append(('ptp/slave rx',data))
        _,_,t4=_ptp_parse(data)
        offset=((t2-t1)-(t4-t3))//2; delay=((t2-t1)+(t4-t3))//2
        return offset,delay
    def close(self): self.sock.close()
class TsnSchedule:
    """802.1Qbv gate control list: (duration_ns, gate_mask) over cycle."""
    def __init__(self,cycle_ns,gcl): self.cycle=cycle_ns; self.gcl=gcl
    def validate(self):
        return sum(d for d,_ in self.gcl)==self.cycle and all(d>0 for d,_ in self.gcl)
    def gate_open(self,queue,t_ns):
        t=t_ns%self.cycle
        for dur,mask in self.gcl:
            if t<dur: return bool(mask>>queue & 1)
            t-=dur
        return False
    def worst_latency_ns(self,queue):
        # longest closed stretch for queue within cycle
        worst=cur=0
        for dur,mask in self.gcl*2:
            if mask>>queue & 1: cur=0
            else: cur+=dur; worst=max(worst,cur)
        return min(worst,self.cycle)

# ---------- EtherCAT (frame simulation; hardware note) ----------
# EtherType 0x88A4. Real EtherCAT needs ESC ASIC/FPGA IP in each slave:
# frames are processed on-the-fly in hardware, working counter incremented
# per slave. Software here encodes/decodes datagrams only, not a master stack.
EC_MAC_MASTER=bytes.fromhex('001122334455'); EC_MAC_SLAVE=bytes.fromhex('66778899aabb')
def ec_frame(datagrams):
    body=b''
    for i,(cmd,addr,offset,data) in enumerate(datagrams):
        body+=bytes([cmd,0])+struct.pack('<HHH',addr,offset,len(data)|(0x8000 if i<len(datagrams)-1 else 0))
        body+=data+struct.pack('<H',0)  # working counter
    return EC_MAC_SLAVE+EC_MAC_MASTER+struct.pack('>HH',0x88A4,len(body)|0x1000)+body
def ec_parse(frame):
    assert struct.unpack('>H',frame[12:14])[0]==0x88A4
    off=16; out=[]
    while off<len(frame):
        cmd=frame[off]; addr,offset,ln=struct.unpack('<HHH',frame[off+2:off+8])
        data=frame[off+8:off+8+(ln&0x7FF)]; wkc=struct.unpack('<H',frame[off+8+(ln&0x7FF):off+10+(ln&0x7FF)])[0]
        out.append((cmd,addr,offset,data,wkc)); off+=10+(ln&0x7FF)
        if not ln&0x8000: break
    return out
class EtherCatSlave:
    """Slave ESC register/process-data simulation."""
    def __init__(self,station=0x1001):
        self.station=station; self.regs={0x0000:b'\x01\x00',0x0910:b'\x08'}  # type, AL status op
        self.outputs=bytearray(4); self.inputs=bytes([1,0,255,7]); self.trace=[]
    def handle(self,frame):
        self.trace.append(('ethercat/slave rx',frame)); dgs=[]
        for cmd,addr,offset,data,wkc in ec_parse(frame):
            if addr==self.station:
                wkc+=1
                if cmd==4: data=self.regs.get(offset,b'\x00'*len(data))[:len(data)]  # APRD/FPRD read
                elif cmd==5: self.outputs[:len(data)]=data  # write outputs
                elif cmd==12: data=bytes(self.inputs[:len(data)])  # LRW read inputs
            dgs.append((cmd,addr,offset,data))
        # rebuild with wkc
        body=b''
        for i,(cmd,addr,offset,data) in enumerate(dgs):
            body+=bytes([cmd,0])+struct.pack('<HHH',addr,offset,len(data)|(0x8000 if i<len(dgs)-1 else 0))
            body+=data+struct.pack('<H',1 if addr==self.station else 0)
        out=EC_MAC_MASTER+EC_MAC_SLAVE+struct.pack('>HH',0x88A4,len(body)|0x1000)+body
        self.trace.append(('ethercat/slave tx',out)); return out
class EtherCatMaster:
    """Master (simulated exchange)."""
    def __init__(self,slave): self.slave=slave; self.trace=[]
    def _exchange(self,dgs):
        frame=ec_frame(dgs); self.trace.append(('ethercat/master tx',frame))
        resp=self.slave.handle(frame); self.trace.append(('ethercat/master rx',resp))
        return ec_parse(resp)
    def read_reg(self,offset,n=2): return self._exchange([(4,self.slave.station,offset,b'\x00'*n)])[0]
    def write_outputs(self,data): return self._exchange([(5,self.slave.station,0x0F00,bytes(data))])[0]
    def read_inputs(self): return self._exchange([(12,self.slave.station,0x1000,b'\x00'*4)])[0]
