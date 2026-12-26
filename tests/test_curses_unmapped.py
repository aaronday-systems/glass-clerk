from dataclasses import asdict
import io
from types import SimpleNamespace

import pytest

from glass_clerk import terminal as t


class CursesError(Exception):
    pass


class Screen:
    def __init__(self, height=24, width=80, keys=()):
        self.height,self.width=height,width
        self.keys=iter(keys);self.frames=[];self.cells={};self.attrs={};self.blocking=None;self.keypad_enabled=None
    def getmaxyx(self):return self.height,self.width
    def erase(self):self.cells={};self.attrs={}
    def addstr(self,y,x,text,attr=0):
        assert isinstance(text,str) and isinstance(attr,int)
        assert 0<=y<self.height and 0<=x<self.width
        assert x+len(text)<=self.width
        for offset,ch in enumerate(text):self.cells[y,x+offset]=ch;self.attrs[y,x+offset]=attr
    def refresh(self):self.frames.append(dict(self.cells))
    def getch(self):return next(self.keys)  # Exhaustion fails a broken loop instead of hanging.
    def nodelay(self,flag):self.blocking=not flag
    def keypad(self,flag):self.keypad_enabled=flag
    def text(self):return '\n'.join(''.join(self.cells.get((y,x),' ') for x in range(self.width)).rstrip() for y in range(self.height))


def fake_curses(colors=0,fail_color=False):
    c=SimpleNamespace(error=CursesError,A_NORMAL=0,A_REVERSE=1<<16,A_BOLD=1<<17,A_DIM=1<<18,
        COLOR_BLACK=0,COLOR_CYAN=6,COLOR_BLUE=4,COLOR_RED=1,COLORS=colors,
        KEY_UP=1001,KEY_DOWN=1002,KEY_PPAGE=1003,KEY_NPAGE=1004,KEY_ENTER=1005)
    c.has_colors=lambda:bool(colors)
    c.start_color=lambda:None;c.use_default_colors=lambda:None
    c.cursor=[];c.curs_set=lambda value:c.cursor.append(value)
    def init_pair(index,fg,bg):
        if fail_color:raise CursesError('unsupported colors')
        assert isinstance(index,int) and index>0
        assert isinstance(fg,int) and 0<=fg<colors
        assert isinstance(bg,int) and 0<=bg<colors
    c.init_pair=init_pair
    c.color_pair=lambda index:index<<8
    return c


@pytest.fixture
def ui(monkeypatch,tmp_path):
    c=fake_curses();monkeypatch.setattr(t,'curses',c)
    app=t.GlassClerkTerminal(packs_dir=tmp_path,fields={'a':1},required_fields=['a'],allowed_fields=['a'],
                            form_id='specific-form',stdout=io.StringIO())
    return c,app


@pytest.mark.parametrize('colors,fail_color', [(0,False),(8,False),(256,False),(256,True)])
def test_theme_supports_monochrome_low_color_and_color_failure(monkeypatch,colors,fail_color):
    monkeypatch.setattr(t,'curses',fake_curses(colors,fail_color))
    theme=t._init_theme()
    assert all(isinstance(value,int) and value>=0 for value in asdict(theme).values())
    assert theme.selected!=theme.normal


def test_theme_without_curses_is_safe(monkeypatch):
    monkeypatch.setattr(t,'curses',None)
    assert all(value==0 for value in asdict(t._init_theme()).values())


@pytest.mark.parametrize('y,x,text,expected', [(-1,0,'abc',''),(2,0,'abc',''),(0,5,'abc',''),
    (0,-2,'abcdef','cdef'),(0,3,'abcdef','ab'),(0,0,'abc','abc')])
def test_safe_draw_clips_coordinates_and_text(ui,y,x,text,expected):
    screen=Screen(2,5)
    t._safe_addstr(screen,y,x,text,7)
    assert ''.join(screen.cells.values())==expected
    assert all(attr==7 for attr in screen.attrs.values())


@pytest.mark.parametrize('kind', ['curses','unexpected','no_curses'])
def test_safe_draw_only_swallows_terminal_boundary_errors(monkeypatch,ui,kind):
    error=CursesError('boundary') if kind!='unexpected' else ValueError('bug')
    screen=Screen()
    def fail(*args):raise error
    screen.addstr=fail
    if kind=='no_curses':monkeypatch.setattr(t,'curses',None)
    if kind=='curses':t._safe_addstr(screen,0,0,'x')
    else:
        with pytest.raises(type(error)):t._safe_addstr(screen,0,0,'x')


@pytest.mark.parametrize('height,width', [(23,80),(24,79),(24,80),(30,100)])
def test_draw_handles_small_terminal_and_renders_current_identity(ui,height,width):
    _,app=ui;screen=Screen(height,width);state=t.TuiState(selected=2)
    theme=t._init_theme();t._draw_tui(screen,theme,app,state)
    assert len(screen.frames)==1
    if height<24 or width<80:
        assert 'Window too small' in screen.text()
        assert 'Validate Current Fields' not in screen.text()
    else:
        assert 'specific-form' in screen.text() and 'Glass Clerk' in screen.text()
        assert 'Validate Current Fields' in screen.text()
        assert any(value==theme.selected for value in screen.attrs.values())
        assert 'Enter select' in screen.text()


@pytest.mark.parametrize('top,expected', [(-2,0),(0,0),(100,29)])
def test_output_pane_scroll_is_clamped_and_shows_the_right_slice(ui,top,expected):
    _,app=ui;screen=Screen();state=t.TuiState(active_tab=1,output_top=top,output_lines=[f'row-{i:02}' for i in range(50)])
    t._draw_tui(screen,t._init_theme(),app,state)
    assert state.output_top==expected
    assert f'row-{expected:02}' in screen.text()
    assert f'row-{expected+20:02}' in screen.text()
    assert 'row-50' not in screen.text()


@pytest.mark.parametrize('keys', [[ord('q')],[ord('Q')]])
def test_curses_loop_initializes_input_and_quits(ui,keys):
    c,app=ui;screen=Screen(keys=keys)
    assert t._curses_main(screen,app)==0
    assert c.cursor==[0]
    assert screen.blocking is True and screen.keypad_enabled is True
    assert screen.frames


@pytest.mark.parametrize('up,down', [('k','j'),('KEY_UP','KEY_DOWN')])
def test_navigation_clamps_menu_and_enter_dispatches_selected_action(ui,up,down):
    c,app=ui
    up_key=getattr(c,up) if up.startswith('KEY_') else ord(up)
    down_key=getattr(c,down) if down.startswith('KEY_') else ord(down)
    # Up at the top stays at Validate; down reaches Show, then the final Quit item.
    screen=Screen(keys=[up_key,10,down_key,13,*([down_key]*30),c.KEY_ENTER])
    assert t._curses_main(screen,app)==0
    assert app.last_result['result']['decision']=='allow'
    assert any('"policy_mode"' in ''.join(frame.values()) for frame in screen.frames)


def test_tabs_and_page_keys_scroll_then_command_resets_position(ui,monkeypatch):
    c,app=ui;seen=[]
    app.fields={f'field{i}':i for i in range(50)}
    draw=t._draw_tui
    def inspect(screen,theme,actual_app,state):
        draw(screen,theme,actual_app,state)
        seen.append((state.active_tab,state.output_top))
    monkeypatch.setattr(t,'_draw_tui',inspect)
    screen=Screen(keys=[10,c.KEY_NPAGE,c.KEY_NPAGE,c.KEY_PPAGE,9,9,13,ord('q')])
    assert t._curses_main(screen,app)==0
    assert (1,8) in seen and (1,16) in seen
    assert any(tab==0 for tab,top in seen[1:])
    assert seen[-1]==(1,0)
