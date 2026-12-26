import io
import json
import os
from pathlib import Path
import subprocess
import sys
from types import SimpleNamespace

import pytest

from glass_clerk import mech_integration as mech


def test_real_child_cannot_inherit_parent_input_environment_or_working_directory(tmp_path):
    script = '''
import json, shlex, sys
from pathlib import Path
from glass_clerk.mech_integration import run_action_wrapper
child = "import json,os,sys;print(json.dumps(dict(cwd=os.getcwd(),input=sys.stdin.read(),marker=os.getenv('GC_TEST_PARENT_ONLY'),pid=os.getpid(),sid=os.getsid(0))))"
argv=[sys.executable,'-c',child]
result=run_action_wrapper(pre_action_result={'mech_decision':'allow'},action_command=shlex.join(argv),timeout_s=3,enforce_blocking=True,allowed_command_prefixes=[argv],unsafe_capture_output_text=True,execution_cwd=Path(sys.argv[1]))
print(json.dumps(result))
'''
    env = dict(os.environ, GC_TEST_PARENT_ONLY='must-not-leak')
    result = subprocess.run([sys.executable, '-c', script, str(tmp_path)], input='parent input',
                            text=True, capture_output=True, env=env, timeout=8)
    assert result.returncode == 0, result.stderr
    wrapper = json.loads(result.stdout)
    assert wrapper['status'] == 'succeeded'
    child = json.loads(wrapper['details']['stdout'])
    assert child['cwd'] == str(tmp_path)
    assert child['input'] == ''
    assert child['marker'] is None
    assert child['pid'] == child['sid']


def test_executable_lookup_uses_controlled_path_not_parent_path(tmp_path, monkeypatch):
    monkeypatch.setenv('PATH', str(tmp_path))
    result = mech.run_action_wrapper(pre_action_result={'mech_decision': 'allow'}, action_command='true',
        timeout_s=1, enforce_blocking=True, allowed_command_prefixes=[['true']], execution_cwd=tmp_path)
    assert result['status'] == 'succeeded'
    assert Path(result['details']['resolved_executable_path']).is_absolute()


@pytest.mark.parametrize('name', ['missing', './missing'])
def test_unresolvable_executable_has_no_claimed_resolution(tmp_path, name):
    result = mech.run_action_wrapper(pre_action_result={'mech_decision': 'allow'}, action_command=name,
        timeout_s=1, enforce_blocking=True, allowed_command_prefixes=[[name]], execution_cwd=tmp_path)
    assert result['status'] == 'invoke_error'
    assert result['details']['resolved_executable_path'] is None
    assert result['details']['executed_command'] == []


@pytest.mark.parametrize('pending_stream', [0, 1])
def test_output_drainers_fail_closed_without_unbounded_wait_or_exit_blocking(monkeypatch, tmp_path, pending_stream):
    # A child can exit while a descendant still owns one pipe. Model that OS fault without leaving a process behind.
    joins = []
    threads = []
    class PendingDrain:
        def __init__(self, **kwargs):
            assert kwargs.get('daemon') is True, 'unfinished pipe drains must not hold interpreter exit open'
            self.index = len(threads)
            threads.append(self)
        def start(self):
            pass
        def join(self, timeout=None):
            assert timeout is not None and 0 < timeout <= 2, 'pipe drain waits must remain bounded'
            joins.append(self.index)
        def is_alive(self):
            return self.index == pending_stream
    process = SimpleNamespace(stdout=io.BytesIO(), stderr=io.BytesIO(), wait=lambda **kw: 0)
    monkeypatch.setattr(mech.subprocess, 'Popen', lambda *args, **kwargs: process)
    monkeypatch.setattr(mech.threading, 'Thread', PendingDrain)
    with pytest.raises(mech.ActionReportingError, match='output capture did not terminate') as error:
        mech._run_command_with_timeout(command=['fixture'], timeout_s=1, resolved_executable_path='/fixture',
            unsafe_capture_output_text=False, execution_cwd=tmp_path)
    assert joins == [0, 1]
    assert error.value.execution_started is True
    assert error.value.action_wrapper_result is None


def test_capture_reads_in_bounded_chunks_and_respects_one_second_timeout(monkeypatch, tmp_path):
    waits = []
    class BoundedStream(io.BytesIO):
        def read(self, size=-1):
            assert 0 < size <= 8192, 'output must be drained without an unbounded allocation'
            return super().read(size)
    def wait(timeout=None):
        waits.append(timeout)
        return 0
    process = SimpleNamespace(stdout=BoundedStream(b'output'), stderr=BoundedStream(b''), wait=wait)
    monkeypatch.setattr(mech.subprocess, 'Popen', lambda *args, **kwargs: process)
    result = mech._run_command_with_timeout(command=['fixture'], timeout_s=1, resolved_executable_path='/fixture',
        unsafe_capture_output_text=True, execution_cwd=tmp_path)
    assert waits == [1]
    assert result['stdout'] == 'output'


def test_git_metadata_is_bounded_and_uses_repository_context(monkeypatch, tmp_path):
    calls = []
    def run(argv, **kwargs):
        assert argv[1:] in [['rev-parse', 'HEAD'], ['status', '--porcelain']]
        assert kwargs['cwd'] == Path(mech.__file__).resolve().parents[2]
        assert 0 < kwargs['timeout'] <= 5
        calls.append(argv)
        return subprocess.CompletedProcess(argv, 0, 'a' * 40 if argv[1] == 'rev-parse' else ' M tracked.py\n', '')
    monkeypatch.chdir(tmp_path)
    monkeypatch.setattr(mech.subprocess, 'run', run)
    assert mech._git_commit() == 'a' * 40
    assert mech._git_dirty() is True
    assert len(calls) == 2


@pytest.mark.parametrize('text', ['a' * 39, 'X' * 40])
def test_git_metadata_never_claims_malformed_object_ids(monkeypatch, text):
    monkeypatch.setattr(mech, '_run_git_metadata', lambda *args: subprocess.CompletedProcess(args, 0, text, ''))
    assert mech._git_commit() is None
