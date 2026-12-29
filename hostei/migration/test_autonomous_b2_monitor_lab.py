import unittest
from autonomous_b2_monitor_lab import count_versions,Monitor,InventoryRejected
class Fake:
    def __init__(self,pages):self.pages=list(pages);self.calls=[]
    def list_object_versions(self,**kw):
        self.calls.append(kw);assert kw["Bucket"]=="example-bucket" and kw["Prefix"]=="production/" and kw["MaxKeys"]==1000
        if not self.pages:raise AssertionError("unexpected extra page")
        page=self.pages.pop(0)
        if isinstance(page,Exception):raise page
        return page
def v(n,key=None,latest=True,size=1):
    return {"Key":key or "production/"+str(n),"VersionId":"v"+str(n),"IsLatest":latest,"Size":size}
def page(vs=None,ds=None,next=None):
    return {"Versions":vs or [],"DeleteMarkers":ds or [],"IsTruncated":next is not None,**({"NextKeyMarker":next[0],"NextVersionIdMarker":next[1]} if next else {})}
class B2MonitorTest(unittest.TestCase):
    def test_exact_pagination(self):
        a=Fake([page([v(1),v(2)],next=("production/2","v2")),page([v(3,latest=False)],[{"Key":"production/3","VersionId":"d3","IsLatest":True}])])
        self.assertEqual(count_versions(a,"example-bucket"),{"versions":3,"deleteMarkers":1,"latest":2})
        self.assertEqual(a.calls[1]["KeyMarker"],"production/2");self.assertEqual(a.calls[1]["VersionIdMarker"],"v2")
    def test_duplicate_or_prefix_or_missing_marker(self):
        for pages in ([page([v(1)],next=("production/1","v1")),page([v(1)])],[page([v(1,key="outside/1")])],[{"Versions":[v(1)],"IsTruncated":True}],[{"Versions":[v(1)]}],[page([v(1,size=32*1024**2+1)])],[page([dict(v(1),VersionId="null")])],[page([v(1),v(2,key="production/1")])]):
            with self.assertRaises(InventoryRejected):count_versions(Fake(pages),"example-bucket")
    def test_ceiling_and_repeated_marker(self):
        with self.assertRaises(InventoryRejected):count_versions(Fake([page([v(1),v(2)])]),"example-bucket",ceiling=2)
        with self.assertRaises(InventoryRejected):count_versions(Fake([page([v(1)],next=("production/1","v1")),page([v(2)],next=("production/1","v1"))]),"example-bucket")
    def test_monitor_sticky_error(self):
        now=[1_000_000_000];published=[];a=Fake([page([v(1)]),RuntimeError("synthetic timeout"),page([v(1)])]);m=Monitor(a,"example-bucket","fixture-window-012345",99_000_000_000,published.append,clock=lambda:now[0])
        self.assertTrue(m.sample());now[0]+=1_000_000_000;self.assertFalse(m.sample());self.assertFalse(m.sample());self.assertEqual(len(a.calls),2);self.assertTrue(published[0]["ok"]);self.assertFalse(published[-1]["ok"]);self.assertEqual(published[-1]["versions"],1)
    def test_time_or_count_regression_sticky(self):
        t=[1_000_000_000];out=[];m=Monitor(Fake([page([v(1),v(2)]),page([v(1)])]),"example-bucket","fixture-window-012345",99_000_000_000,out.append,clock=lambda:t[0]);self.assertTrue(m.sample());t[0]+=1;self.assertFalse(m.sample());self.assertFalse(out[-1]["ok"])
        ticks=iter([0,1,16_000_000_002,16_000_000_003]);out=[];m=Monitor(Fake([page([v(1)])]),"example-bucket","fixture-window-012345",99_000_000_000,out.append,clock=lambda:next(ticks));self.assertFalse(m.sample());self.assertFalse(out[-1]["ok"])
if __name__=="__main__":unittest.main()
