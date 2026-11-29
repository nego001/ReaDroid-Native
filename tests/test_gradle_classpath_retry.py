import os, pathlib, subprocess, tempfile, unittest
SCRIPT=pathlib.Path(__file__).with_name('gradle-classpath-retry.sh')
class RetryTests(unittest.TestCase):
    def run_case(self,mode):
        with tempfile.TemporaryDirectory() as td:
            p=pathlib.Path(td)
            (p/'sleep').write_text('#!/bin/sh\nprintf "%s\\n" "$1" >> "$STATE/sleeps"\n')
            (p/'fake').write_text('''#!/bin/sh
n=0; [ ! -f "$STATE/count" ] || n=$(cat "$STATE/count")
n=$((n+1)); echo "$n" > "$STATE/count"
case "$MODE" in
 success) exit 0;;
 recover) [ "$n" -lt 3 ] || exit 0;;
 functional) echo 'AssertionError'; exit 7;;
 otherhost) echo "Could not resolve all artifacts for configuration ':classpath'"; echo "Could not GET 'https://example.org/maven2/a'. Received status code 429"; exit 8;;
 wrongphase) echo "Could not GET 'https://repo.maven.apache.org/maven2/a'. Received status code 429"; exit 9;;
esac
echo "Could not resolve all artifacts for configuration ':classpath'."
echo "Could not GET 'https://repo.maven.apache.org/maven2/a'. Received status code 429 from server: Too Many Requests"
exit 13
''')
            for name in ('sleep','fake'): (p/name).chmod(0o755)
            env=dict(os.environ,PATH=str(p)+':'+os.environ['PATH'],STATE=td,MODE=mode)
            result=subprocess.run(['bash',str(SCRIPT),str(p/'fake')],env=env,capture_output=True,text=True)
            return result.returncode,int((p/'count').read_text()),(p/'sleeps').read_text().splitlines() if (p/'sleeps').exists() else []
    def test_success(self): self.assertEqual(self.run_case('success'),(0,1,[]))
    def test_recovery(self): self.assertEqual(self.run_case('recover'),(0,3,['30','60']))
    def test_exhausted(self): self.assertEqual(self.run_case('exhausted'),(13,3,['30','60']))
    def test_functional(self): self.assertEqual(self.run_case('functional'),(7,1,[]))
    def test_other_host(self): self.assertEqual(self.run_case('otherhost'),(8,1,[]))
    def test_wrong_phase(self): self.assertEqual(self.run_case('wrongphase'),(9,1,[]))
if __name__=='__main__': unittest.main(verbosity=2)
