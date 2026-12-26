from dataclasses import asdict
import io
import os
import subprocess
import sys

import pytest

from glass_clerk import terminal as t
from glass_clerk.strict_json import load_object, write
from test_curses_unmapped import Screen, fake_curses
from test_terminal_unmapped import app_for


def test_terminal_loads_utf8_under_ascii_locale(tmp_path):
    path=tmp_path/'fields.json';write(path,{'name':'café'})
    script="""
import io,sys
from glass_clerk.terminal import GlassClerkTerminal
app=GlassClerkTerminal(stdout=io.StringIO());app.onecmd('load-fields '+sys.argv[1])
assert app.fields=={'name':'caf\\u00e9'},app.stdout.getvalue()
"""
    env=dict(os.environ,LC_ALL='C',PYTHONUTF8='0',PYTHONCOERCECLOCALE='0',PYTHONIOENCODING='utf-8')
    result=subprocess.run([sys.executable,'-c',script,str(path)],env=env,capture_output=True,text=True,timeout=10)
    assert result.returncode==0,result.stderr


def test_reset_preserves_selected_custom_policy_directory(tmp_path):
    pack=load_object(t.default_packs_dir()/'vendor_onboarding_b_global_v1.json')
    pack.update(strict_mode=False,description='custom policy')
    write(tmp_path/'pack.json',pack)
    app=app_for(tmp_path);app.onecmd('clear-pack');app.onecmd('reset')
    assert app.active_pack.description=='custom policy'
    assert app.strict_mode is False


def test_terminal_entrypoint_defaults_work_without_a_pack(monkeypatch,tmp_path):
    seen=[]
    def inspect(app):
        seen.append(app)
        assert app.form_id=='vendor-onboarding-v1' and app.strict_mode is True
        assert app.active_pack is None
    monkeypatch.setattr(t,'_can_use_curses',lambda:False)
    monkeypatch.setattr(t.GlassClerkTerminal,'cmdloop',inspect)
    assert t.run_terminal(packs_dir=tmp_path)==0
    assert len(seen)==1


def test_global_menu_choice_changes_a_different_current_pack(tmp_path):
    app=app_for(tmp_path,canonical=True);app.onecmd('use-pack vendor_onboarding_a_v1')
    state=t.TuiState()
    assert t._menu_action(app,state,'use_pack_b_global') is False
    assert app.active_pack.pack_id=='vendor_onboarding_b_global_v1'


@pytest.mark.parametrize('text',['\nfirst\n','fileX\n','file with space \n'])
def test_command_capture_preserves_meaningful_output_whitespace_and_suffixes(monkeypatch,tmp_path,text):
    app=app_for(tmp_path)
    monkeypatch.setattr(app,'onecmd',lambda line:app.stdout.write(text))
    assert t._run_command_capture(app,'show')==text.rstrip('\n').splitlines()


def test_state_pane_distinguishes_current_form_from_last_validated_form(tmp_path):
    app=app_for(tmp_path);app.onecmd('validate');app.onecmd('set-form changed')
    text='\n'.join(t._state_lines(app))
    assert 'form_id: changed' in text
    assert 'last_result.form_id: custom' in text
    app=app_for(tmp_path,canonical=True)
    assert 'active_pack_id: vendor_onboarding_b_global_v1' in t._state_lines(app)


@pytest.mark.parametrize('colors',[8,256])
def test_theme_uses_initialized_readable_colors_and_visible_selection(monkeypatch,colors):
    c=fake_curses(colors);pairs={}
    original=c.init_pair
    def init_pair(index,fg,bg):
        original(index,fg,bg);pairs[index]=(fg,bg)
    def color_pair(index):
        assert index in pairs, 'rendered colors must have been initialized'
        return index<<8
    c.init_pair=init_pair;c.color_pair=color_pair;monkeypatch.setattr(t,'curses',c)
    theme=t._init_theme()
    for attr in asdict(theme).values():
        pair=(attr>>8)&255
        if pair:assert pairs[pair][0]!=pairs[pair][1]
    normal=pairs[(theme.normal>>8)&255];selected=pairs[(theme.selected>>8)&255]
    assert normal[1]!=selected[1], 'selection must have a distinct background'


def test_safe_draw_negative_x_starts_at_left_edge(monkeypatch):
    monkeypatch.setattr(t,'curses',fake_curses())
    screen=Screen(2,8);t._safe_addstr(screen,0,-2,'abcdef')
    assert screen.cells=={(0,i):ch for i,ch in enumerate('cdef')}


@pytest.mark.parametrize('tab',[0,1])
def test_draw_exposes_active_policy_tab_and_exact_selected_menu_item(monkeypatch,tmp_path,tab):
    monkeypatch.setattr(t,'curses',fake_curses())
    app=app_for(tmp_path,canonical=True);screen=Screen(30,160)
    state=t.TuiState(selected=2,active_tab=tab,output_lines=['output value'])
    theme=t._init_theme();t._draw_tui(screen,theme,app,state)
    header=screen.text().splitlines()[0]
    assert app.active_pack.pack_id in header
    assert t.GLASS_CLERK_TUI_TITLE in header and t.GLASS_CLERK_TUI_VERSION in header
    tabs=screen.text().splitlines()[1]
    assert '['+t.TAB_LABELS[tab]+']' in tabs
    assert '['+t.TAB_LABELS[1-tab]+']' not in tabs
    for i in range(len(t.MENU_ITEMS)):
        assert screen.attrs[i+2,0]==(theme.selected if i==2 else theme.normal)
    # The separator must remain intact; long menu labels cannot overwrite another pane.
    assert all(screen.cells[y,80]==t.DIVIDER for y in range(2,29))


def test_long_content_does_not_overwrite_pane_separator_or_identity(monkeypatch,tmp_path):
    monkeypatch.setattr(t,'curses',fake_curses());app=app_for(tmp_path)
    screen=Screen();state=t.TuiState(active_tab=1,output_lines=['long output '*20])
    t._draw_tui(screen,t._init_theme(),app,state)
    assert all(screen.cells[y,40]==t.DIVIDER for y in range(2,23))
    assert 'Glass Clerk' in screen.text().splitlines()[0]
    assert '[Output]' in screen.text().splitlines()[1]


def test_short_output_cannot_scroll_off_screen(monkeypatch,tmp_path):
    monkeypatch.setattr(t,'curses',fake_curses());app=app_for(tmp_path)
    screen=Screen();state=t.TuiState(active_tab=1,output_top=100,output_lines=['only row'])
    t._draw_tui(screen,t._init_theme(),app,state)
    assert state.output_top==0 and 'only row' in screen.text()


def test_curses_input_flags_obey_native_integer_protocol(monkeypatch,tmp_path):
    monkeypatch.setattr(t,'curses',fake_curses())
    class NativeScreen(Screen):
        def nodelay(self,flag):
            assert isinstance(flag,int), 'native curses expects an integer flag'
            super().nodelay(flag)
    assert t._curses_main(NativeScreen(keys=[ord('q')]),app_for(tmp_path))==0
