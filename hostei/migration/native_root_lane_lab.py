"""Explicit post-cutover V4 lane wrapper. No live launcher or credentials.
Existing RootLane preflight / send / final closure retained; count gate is
explicitly replaced only by independently authenticated native+UID evidence.
"""
from source_stream_contract import require
from window_root_adapter import RootLane,PinnedV2
from window_job import check_counts
from native_baseline_lab import FrozenNativeBaseline

class NativeRootLane(RootLane):
    def __init__(self,c,lane,spec,spec_pin,uid_readback,health,deadline,client_class=PinnedV2):
        require(callable(uid_readback) and callable(health),"independent native evidence callbacks")
        self._native_spec=spec;self._native_pin=spec_pin;self._uid_readback=uid_readback
        self._native_health=health;self._native_deadline=deadline
        self._native_gate=None;self._preflighting=False
        super().__init__(c,lane,client_class=client_class)
    def preflight(self):
        require(self._native_gate is None,"no native rebase")
        self._preflighting=True
        try:return super().preflight()
        finally:self._preflighting=False
    def check_counts(self):
        if self._native_gate is None:
            require(self._preflighting,"native preflight missing")
            self._native_gate=FrozenNativeBaseline(self.client,self.j,self.account,self.l["boxes"],self._native_spec,self._native_pin,self._uid_readback,self._native_health,self._native_deadline)
            return
        return check_counts(self.client,self.j,self.account,self.l["boxes"],self._native_gate,self._uid_readback)
    def send(self,p):
        # A native arrival between previous checkpoint and next send must hold
        # before dispatch. After send, exact durable UID receipts already exist;
        # any identity/readback failure raises and never retries APPEND.
        require(self._native_gate is not None,"native preflight missing")
        self.check_counts()
        n,b=super().send(p)
        self.check_counts()
        return n,b
    # RootLane.reconcile_and_close calls this overridden check_counts, then
    # closes protected handles regardless of readback success or sticky stop.
