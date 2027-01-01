use super::*;

fn limits() -> Limits {
    Limits {
        file_work: Some(100),
        file_memory: Some(100),
        page_work: Some(30),
        page_memory: Some(30),
        ..Limits::OFF
    }
}

fn reasons(report: Report) -> Vec<Reason> {
    report.reasons().collect()
}

#[test]
fn work_is_refused_past_the_limit_and_from_then_on() {
    let ((), report) = file(limits(), || {
        assert!(work(60));
        assert!(work(40));
        assert!(!stopped());
        assert!(!work(1));
        assert!(stopped());
        assert!(!work(0));
        assert_eq!(check(0), Err(Spent));
    });
    assert_eq!(report.work, 100);
    assert_eq!(reasons(report), [Reason::Work]);
}

#[test]
fn a_loop_ends_where_the_budget_does() {
    let (done, report) = file(limits(), || each(0..1000).count());
    assert_eq!(done, 100);
    assert!(report.is_partial());
}

#[test]
fn memory_past_the_limit_stops_the_work_too() {
    let ((), report) = file(limits(), || {
        assert!(memory(70));
        let held = hold(30).unwrap();
        drop(held);
        assert!(memory(30));
        assert!(!stopped());
        assert!(hold(1).is_err());
        assert!(!work(1));
        assert!(!memory(0));
    });
    assert_eq!(report.peak_memory, 100);
    assert_eq!(reasons(report), [Reason::Memory]);
}

#[test]
fn off_is_no_limit() {
    let ((), report) = file(Limits::OFF, || {
        assert!(work(u64::MAX / 2));
        assert!(memory(u64::MAX / 2));
        page(|| assert!(work(1 << 40))).0
    });
    assert!(!report.is_partial());
}

#[test]
fn a_page_that_stops_leaves_the_next_one_its_share() {
    let ((), report) = file(limits(), || {
        let ((), first) = page(|| {
            assert!(memory(30));
            assert!(!work(31));
        });
        assert_eq!(reasons(first), [Reason::Work]);
        let ((), second) = page(|| {
            assert!(memory(30));
            assert!(work(30));
        });
        assert!(!second.is_partial());
        assert_eq!(second.work, 30);
    });
    assert_eq!(report.work, 30);
    assert_eq!(report.peak_memory, 30);
    assert_eq!(reasons(report), [Reason::Work]);
}

#[test]
fn pages_together_stay_in_the_budget_of_the_file() {
    let (pages, report) = file(limits(), || {
        (0..10)
            .map(|_| page(|| each(0..30).count()).1)
            .filter(|page| !page.is_partial())
            .count()
    });
    assert_eq!(pages, 3);
    assert_eq!(report.work, 100);
}

#[test]
fn a_page_after_the_end_of_the_budget_is_partial() {
    let ((), _) = file(limits(), || {
        assert!(!work(101));
        let (drawn, report) = page(|| work(1));
        assert!(!drawn);
        assert!(report.is_partial());
    });
}

#[test]
fn preparing_leaves_half_of_the_budget_for_the_pages() {
    let ((), report) = file(limits(), || {
        let (laid_out, first) = prepare(|| {
            assert!(memory(40));
            each(0..1000).count()
        });
        assert_eq!(laid_out, 50);
        assert!(first.is_partial());
        assert!(page(|| work(25)).0);
        assert!(hold(61).is_err());
    });
    assert_eq!(reasons(report), [Reason::Work, Reason::Memory]);
}

#[test]
fn a_file_inside_a_file_is_charged_to_both() {
    let ((), report) = file(limits(), || {
        let wide = Limits {
            file_work: Some(1000),
            ..Limits::OFF
        };
        let (done, _) = file(wide, || each(0..1000).count());
        assert_eq!(done, 100);
    });
    assert_eq!(report.work, 100);
}

#[test]
fn a_panic_puts_the_outer_budget_back() {
    let ((), report) = file(limits(), || {
        let caught = std::panic::catch_unwind(|| page(|| -> () { panic!("in a page") }));
        assert!(caught.is_err());
        assert!(work(100));
    });
    assert!(!report.is_partial());
    let caught = std::panic::catch_unwind(|| file(limits(), || -> () { panic!("in a file") }));
    assert!(caught.is_err());
    assert!(work(1 << 40), "no budget is left behind");
}

/// The entry points open the budget on the large stack's thread for this reason.
#[test]
fn a_budget_is_of_its_thread() {
    let ((), report) = file(limits(), || {
        std::thread::scope(|scope| {
            assert!(scope.spawn(|| work(1 << 40)).join().unwrap());
        });
    });
    assert_eq!(report.work, 0);
}

#[test]
fn what_another_thread_used_is_added() {
    let other = |units| {
        let run = move || {
            file(limits(), || {
                assert!(memory(40));
                left_out(Reason::LeftOut);
                assert!(work(units));
            })
            .1
        };
        std::thread::spawn(run).join().unwrap()
    };
    let ((), report) = file(limits(), || {
        assert!(memory(10));
        add(other(60));
        assert!(!stopped());
        add(other(60));
        assert!(stopped());
    });
    assert_eq!((report.work, report.peak_memory), (100, 50));
    assert_eq!(reasons(report), [Reason::Work, Reason::LeftOut]);
}

#[test]
fn ticks_of_the_copied_modules_are_work() {
    let hook: fn() = progress::<64>;
    let ((), report) = file(limits(), || {
        hook();
        hook();
        assert!(stopped());
    });
    assert_eq!(report.work, 64);
}

/// Of 128 bytes, 112 are for reading the file, and of these 105 for its first
/// part and 7 for the next.
#[test]
fn a_part_leaves_memory_for_the_others_and_for_the_pages() {
    let limits = Limits {
        file_memory: Some(128),
        ..limits()
    };
    let ((), report) = file(limits, || {
        let ((), report) = prepare_all(|| {
            part(|| {
                assert!(memory(105));
                assert!(!memory(1));
            });
            assert!(!stopped());
            part(|| assert!(memory(7)));
            assert!(work(50));
            assert!(!work(2));
        });
        assert_eq!(reasons(report), [Reason::Work, Reason::Memory]);
        assert!(memory(16) && work(48));
    });
    assert_eq!(report.peak_memory, 128);
    let ((), report) = file(Limits::OFF, || {
        prepare_all(|| part(|| assert!(memory(1 << 50)))).0
    });
    assert_eq!(reasons(report), []);
}

#[test]
fn what_is_left_out_is_told_without_stopping() {
    let ((), report) = file(limits(), || {
        page(|| left_out(Reason::LeftOut));
        assert!(work(100));
    });
    assert_eq!(reasons(report), [Reason::LeftOut]);
}
