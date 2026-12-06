use super::*;
use std::fs::{File, FileTimes};
use std::time::{Duration, SystemTime};

fn fixture() -> tempfile::TempDir {
    let temp = tempfile::tempdir().expect("tempdir");
    std::fs::create_dir_all(temp.path().join("big")).expect("mkdir");
    std::fs::write(temp.path().join("big/data.bin"), vec![b'x'; 8192]).expect("write");
    std::fs::create_dir_all(temp.path().join("small")).expect("mkdir");
    std::fs::write(temp.path().join("small/one.txt"), b"one").expect("write");
    std::fs::write(temp.path().join("top.txt"), b"top").expect("write");
    let when = SystemTime::now() - Duration::from_secs(10 * 86_400);
    for relative in ["big/data.bin", "small/one.txt"] {
        File::options()
            .read(true)
            .open(temp.path().join(relative))
            .expect("open")
            .set_times(FileTimes::new().set_modified(when))
            .expect("set mtime");
    }
    temp
}

fn names(app: &App) -> Vec<String> {
    app.visible()
        .iter()
        .map(|index| app.rows()[*index].name.clone())
        .collect()
}

#[test]
fn the_explorer_opens_on_the_root_and_shows_every_entry() {
    let temp = fixture();
    let app = App::open(temp.path()).expect("open");
    assert_eq!(app.cwd, temp.path());
    let mut names = names(&app);
    names.sort();
    assert_eq!(names, ["big", "small", "top.txt"]);
    assert_eq!(app.selected(), 0, "something is selected from the start");
}

#[test]
fn a_keystroke_moves_the_selection_without_leaving_the_list() {
    let temp = fixture();
    let mut app = App::open(temp.path()).expect("open");
    app.on_key(KeyCode::Char('k'));
    assert_eq!(app.selected(), 0, "up at the top stays at the top");
    app.on_key(KeyCode::Char('j'));
    assert_eq!(app.selected(), 1);
    app.on_key(KeyCode::End);
    assert_eq!(app.selected(), app.visible().len() - 1);
    app.on_key(KeyCode::Char('j'));
    assert_eq!(app.selected(), app.visible().len() - 1, "and at the bottom");
}

#[test]
fn ascending_at_the_root_does_nothing() {
    let temp = fixture();
    let mut app = App::open(temp.path()).expect("open");
    assert!(!app.ascend());
    assert_eq!(app.cwd, temp.path());
    assert!(app.status.contains("top of the explorer"));
}

#[test]
fn entering_a_directory_and_returning_lands_on_it() {
    let temp = fixture();
    let mut app = App::open(temp.path()).expect("open");
    let index = app
        .visible()
        .iter()
        .position(|row| app.rows()[*row].name == "big")
        .expect("big");
    app.selected = index;
    assert!(app.on_key(KeyCode::Enter) == Action::None);
    assert_eq!(app.cwd, temp.path().join("big"));
    assert_eq!(names(&app), ["data.bin"]);

    app.on_key(KeyCode::Backspace);
    assert_eq!(app.cwd, temp.path());
    assert_eq!(app.selected_row().expect("row").name, "big");
}

#[test]
fn a_file_does_not_open_and_a_symlinked_directory_is_not_followed() {
    let temp = fixture();
    std::os::unix::fs::symlink(temp.path().join("big"), temp.path().join("link")).expect("link");
    let mut app = App::open(temp.path()).expect("open");
    let select = |app: &mut App, name: &str| {
        app.selected = app
            .visible()
            .iter()
            .position(|row| app.rows()[*row].name == name)
            .expect(name);
    };
    select(&mut app, "top.txt");
    app.on_key(KeyCode::Enter);
    assert_eq!(app.cwd, temp.path(), "a file is not a directory");
    select(&mut app, "link");
    app.on_key(KeyCode::Enter);
    assert_eq!(app.cwd, temp.path(), "a link is not followed");
    assert!(app.status.contains("symbolic link"), "{}", app.status);
}

#[test]
fn sort_cycles_and_reverse_flips_the_order() {
    let temp = fixture();
    let mut app = App::open(temp.path()).expect("open");
    assert_eq!(app.sort, Sort::Size);
    app.on_key(KeyCode::Char('s'));
    assert_eq!(app.sort, Sort::Name);
    assert_eq!(names(&app), ["big", "small", "top.txt"]);
    app.on_key(KeyCode::Char('S'));
    assert!(app.reverse);
    assert_eq!(names(&app), ["top.txt", "small", "big"]);
}

#[test]
fn the_filter_narrows_the_list_and_escape_clears_it() {
    let temp = fixture();
    let mut app = App::open(temp.path()).expect("open");
    app.on_key(KeyCode::Char('/'));
    assert_eq!(app.mode, Mode::Filter);
    for character in "to".chars() {
        app.on_key(KeyCode::Char(character));
    }
    assert_eq!(names(&app), ["top.txt"]);
    app.on_key(KeyCode::Enter);
    assert_eq!(app.mode, Mode::Browse);
    assert_eq!(names(&app), ["top.txt"]);

    app.on_key(KeyCode::Esc);
    assert!(app.filter.is_empty(), "escape clears the filter first");
    assert!(!names(&app).is_empty());
    app.on_key(KeyCode::Esc);
    assert_eq!(
        app.on_key(KeyCode::Esc),
        Action::Quit,
        "and quits once nothing is left to clear"
    );
}

#[test]
fn deleting_takes_two_keys_and_the_second_one_confirms_the_first() {
    let temp = fixture();
    let mut app = App::open(temp.path()).expect("open");
    app.on_key(KeyCode::Char('d'));
    assert_eq!(app.mode, Mode::Confirm);
    let pending = app.pending().expect("asked about a row").clone();
    assert_eq!(pending.name, app.selected_row().expect("row").name);

    // A keystroke that is not `y` keeps the entry.
    assert_eq!(app.on_key(KeyCode::Char('n')), Action::None);
    assert_eq!(app.mode, Mode::Browse);
    assert!(app.pending().is_none());
    assert!(temp.path().join("big").exists());
}

#[test]
fn confirming_returns_the_row_that_was_asked_about() {
    let temp = fixture();
    let mut app = App::open(temp.path()).expect("open");
    app.on_key(KeyCode::Char('d'));
    let asked = app.pending().expect("asked").clone();
    let action = app.on_key(KeyCode::Char('y'));
    assert!(matches!(action, Action::Trash(row) if row.path == asked.path));
    assert_eq!(app.mode, Mode::Browse);
    assert!(app.pending().is_none());
}

#[test]
fn a_row_that_was_trashed_disappears_from_the_list() {
    let temp = fixture();
    let mut app = App::open(temp.path()).expect("open");
    let path = temp.path().join("top.txt");
    app.after_trash(
        &path,
        std::path::Path::new("/home/u/.local/share/Trash/files/top.txt"),
    );
    assert!(
        names(&app).iter().all(|name| name != "top.txt"),
        "{:?}",
        names(&app)
    );
    assert!(app.status.contains("moved to"));
}

#[test]
fn measurements_arrive_and_replace_the_pending_size() {
    let temp = fixture();
    let mut app = App::open(temp.path()).expect("open");
    for _ in 0..600 {
        app.tick();
        let measured = app
            .rows()
            .iter()
            .find(|row| row.name == "big")
            .and_then(|row| row.subtree);
        if let Some(measured) = measured {
            assert!(measured.items >= 1, "{measured:?}");
            return;
        }
        std::thread::sleep(Duration::from_millis(5));
    }
    panic!("the sizes never arrived");
}

#[test]
fn the_sizes_settling_leave_the_cursor_on_the_first_row_until_it_is_moved() {
    let temp = tempfile::tempdir().expect("tempdir");
    std::fs::create_dir_all(temp.path().join("aaa")).expect("mkdir");
    std::fs::write(temp.path().join("aaa/one.txt"), b"one").expect("write");
    std::fs::create_dir_all(temp.path().join("zzz")).expect("mkdir");
    std::fs::write(temp.path().join("zzz/big.bin"), vec![b'x'; 65536]).expect("write");

    let mut app = App::open(temp.path()).expect("open");
    assert_eq!(
        app.selected_row().expect("row").name,
        "aaa",
        "an unmeasured list has no sizes to sort by, so it falls back to the name"
    );

    for _ in 0..600 {
        app.tick();
        if app.measuring().is_none() {
            break;
        }
        std::thread::sleep(Duration::from_millis(5));
    }

    assert_eq!(names(&app)[0], "zzz", "the measured sizes re-sort the list");
    assert_eq!(
        app.selected(),
        0,
        "the cursor never left the first row: {:?}",
        names(&app)
    );
    assert_eq!(app.selected_row().expect("row").name, "zzz");
}

#[test]
fn a_moved_cursor_stays_on_its_row_while_sizes_arrive() {
    let temp = fixture();
    let mut app = App::open(temp.path()).expect("open");
    let chosen = app.selected_row().expect("row").path.clone();
    app.on_key(KeyCode::Char('j'));
    let moved_to = app.selected_row().expect("row").path.clone();
    assert_ne!(chosen, moved_to, "the fixture has a second row");

    for _ in 0..600 {
        app.tick();
        if app.measuring().is_none() {
            break;
        }
        std::thread::sleep(Duration::from_millis(5));
    }

    assert_eq!(
        app.selected_row().expect("row").path,
        moved_to,
        "the row the user chose is the row that stays highlighted"
    );
}
