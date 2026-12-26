import pytest

from glass_clerk import terminal as t
from test_curses_unmapped import Screen, fake_curses
from test_terminal_unmapped import app_for


def test_keyboard_loop_consumes_input_before_redrawing(monkeypatch,tmp_path):
    monkeypatch.setattr(t,'curses',fake_curses())
    class InputProgressScreen(Screen):
        reads=0
        def getch(self):
            self.reads+=1
            return super().getch()
        def erase(self):
            assert len(self.frames)<=self.reads, 'redrawing without reading input creates a busy loop'
            super().erase()
    screen=InputProgressScreen(keys=[ord('q')])
    assert t._curses_main(screen,app_for(tmp_path))==0
    assert screen.reads==1


@pytest.mark.parametrize('up',['k','KEY_UP'])
def test_up_moves_back_exactly_one_menu_item(monkeypatch,tmp_path,up):
    c=fake_curses();monkeypatch.setattr(t,'curses',c)
    app=app_for(tmp_path);seen=[];draw=t._draw_tui
    def observe(screen,theme,app,state):
        draw(screen,theme,app,state);seen.append(state.selected)
    monkeypatch.setattr(t,'_draw_tui',observe)
    screen=Screen(keys=[ord('j'),ord('j'),getattr(c,up) if up.startswith('KEY_') else ord(up),13,ord('q')])
    assert t._curses_main(screen,app)==0
    assert seen==[0,1,2,1,1]
    assert app.last_result is None  # Show, not Validate or Toggle Strict.
    assert '"policy_mode"' in screen.text()


def test_page_up_reverses_page_down_and_stops_at_first_row(monkeypatch,tmp_path):
    c=fake_curses();monkeypatch.setattr(t,'curses',c)
    app=app_for(tmp_path);app.fields={f'field{i}':i for i in range(50)}
    seen=[];draw=t._draw_tui
    def observe(screen,theme,app,state):
        draw(screen,theme,app,state);seen.append(state.output_top)
    monkeypatch.setattr(t,'_draw_tui',observe)
    keys=[10,c.KEY_NPAGE,c.KEY_NPAGE,c.KEY_PPAGE,c.KEY_PPAGE,c.KEY_PPAGE,ord('q')]
    assert t._curses_main(Screen(keys=keys),app)==0
    assert seen==[0,0,8,16,8,0,0]


def test_color_capability_without_count_uses_basic_palette(monkeypatch):
    c=fake_curses(8)
    del c.COLORS
    monkeypatch.setattr(t,'curses',c)
    theme=t._init_theme()
    assert isinstance(theme.normal,int) and theme.selected!=theme.normal


def test_one_row_terminal_still_shows_resize_message(monkeypatch,tmp_path):
    monkeypatch.setattr(t,'curses',fake_curses())
    screen=Screen(1,80)
    t._draw_tui(screen,t._init_theme(),app_for(tmp_path),t.TuiState())
    assert 'Window too small' in screen.text()
