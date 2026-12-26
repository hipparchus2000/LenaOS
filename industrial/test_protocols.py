from protocols import *
def test_modbus():
    s=ModbusServer(); c=ModbusClient('127.0.0.1',s.port)
    c.write_reg(5,42); assert c.read_regs(5,1)==[42]
    c.write_coil(2,True); assert c.read_coils(0,4)==[0,0,1,0]
    c.close(); s.close()
def test_eip():
    a=EIPAdapter(); sc=EIPScanner('127.0.0.1',a.port)
    assert b'BareMetalMind' in sc.list_identity()
    assert sc.register()==0x11223344
    assert sc.get_attr(1)==0x1234
    sc.set_attr(10,777); assert sc.get_attr(10)==777
    sc.close(); a.close()
def test_profinet():
    d=ProfinetDevice(); c=ProfinetController(d)
    assert c.identify()==b'baremetalmind-io'
    assert list(c.cyclic([9,8,7,6]))==[9,8,7,6]
    f=pn_parse(c.trace[0][1]); assert f['ethertype']==0x8892

def test_opcua():
    s=OpcUaServer(); c=OpcUaClient('127.0.0.1',s.port)
    c.hello(); c.open_channel(); c.create_session(); c.activate()
    assert 'Temperature' in c.browse(); assert c.read('Temperature')==21.4
    c.write('Setpoint',5050); assert c.read('Setpoint')==5050
    c.close(); s.close()
def test_canopen():
    n=CanOpenNode(); m=CanOpenMaster(n)
    assert m.nmt_start()=='operational'
    assert m.sdo_read(0x1000,0)==0x00040192
    assert m.sdo_write(0x2000,1,1234)==1234
    assert n.heartbeat()[1]==bytes([5])
def test_mqtt_sparkplug():
    b=MqttBroker(); sub=MqttClient('127.0.0.1',b.port,'s'); sub.subscribe('spBv1.0/lena/DDATA/#')
    pub=MqttClient('127.0.0.1',b.port,'p')
    pub.publish('spBv1.0/lena/DDATA/edge1',sparkplug_payload({'temp':21.4}))
    topic,payload=sub.receive(); assert topic.endswith('edge1') and b'temp' in payload
    pub.close(); sub.close(); b.close()
def test_hart():
    d=HartDevice(); m=HartMaster(d)
    assert len(m.identify())>=5
    unit,val=m.read_pv(); assert unit==57 and abs(val-21.4)<0.01
def test_ptp_tsn():
    gm=PtpGrandmaster(); sl=PtpSlave('127.0.0.1',gm.port)
    off,delay=sl.measure(); assert delay>=0 and abs(off)<10_000_000
    sl.close(); gm.close()
    tsn=TsnSchedule(1000000,[(250000,1),(750000,0xFE)])
    assert tsn.validate() and tsn.gate_open(0,0) and not tsn.gate_open(0,500000)
    assert tsn.worst_latency_ns(0)==750000
def test_ethercat():
    es=EtherCatSlave(); em=EtherCatMaster(es)
    assert em.read_reg(0)[4]==1
    assert em.write_outputs([1,2,3,4])[4]==1 and list(es.outputs)==[1,2,3,4]
    assert list(em.read_inputs()[3])==[1,0,255,7]
