from twisted.internet import protocol

class FirstByteSwitchProtocol(protocol.Protocol):
    p = None
    def dataReceived(self, data):
        if self.p is None:
            if not data: return
            m = self.factory.first_byte_to_serverfactory
            key = data[0:1] if isinstance(data, (bytes, bytearray)) else data[0]
            serverfactory = m.get(key)
            if serverfactory is None and isinstance(key, (bytes, bytearray)):
                serverfactory = m.get(bytes(key).decode('latin1'))
            if serverfactory is None:
                serverfactory = self.factory.default_serverfactory
            self.p = serverfactory.buildProtocol(self.transport.getPeer())
            self.p.makeConnection(self.transport)
        self.p.dataReceived(data)
    def connectionLost(self, reason):
        if self.p is not None:
            self.p.connectionLost(reason)

class FirstByteSwitchFactory(protocol.ServerFactory):
    protocol = FirstByteSwitchProtocol
    
    def __init__(self, first_byte_to_serverfactory, default_serverfactory):
        self.first_byte_to_serverfactory = first_byte_to_serverfactory
        self.default_serverfactory = default_serverfactory
    
    def startFactory(self):
        for f in list(self.first_byte_to_serverfactory.values()) + [self.default_serverfactory]:
            f.doStart()
    
    def stopFactory(self):
        for f in list(self.first_byte_to_serverfactory.values()) + [self.default_serverfactory]:
            f.doStop()
