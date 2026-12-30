// SPDX-FileCopyrightText: 2026 Nicole Roy
// SPDX-License-Identifier: MPL-2.0

//! A picture whose pixels are moved where a document only moved them is octet
//! for octet the one that a simple model draws from nothing: in both ways to
//! scroll, by any amount, with other changes among them, over and under all that
//! there can be, however many batches come before a drawing, and wherever that
//! is stopped or dropped.

mod common;

use aspis_raster::{Color, Factor, Num, Opacity, PixelRect, Point, Raster};
use aspis_svg::{
    Attribute, Bound, Document, Glyphs, Handle, Ink, Kind, Letters, ROOT, Refused, SEARCH, Scroll,
    Segment, Size, Step, Tools, Visibility,
    limits::DAMAGE,
    work::{LARGEST, copied},
};
use common::{
    ANY, Random,
    change::{Change, Value, with_ops},
    draw::{Inked, Pads, Picture, draw},
    letters::{Uneven, console},
    model::Model,
    r, random, runs,
};

/// How often a run met something.
#[derive(Debug, Default)]
struct Tally {
    drawings: u64,
    /// Drawings that began with a move, by the way of the pad.
    moved: [u64; 2],
    /// Those with more than one batch in them.
    joined: u64,
    /// Those that went up, down, to a side, and by no whole row.
    up: u64,
    down: u64,
    aside: u64,
    odd: u64,
    /// The pixels that were moved, of those that would have been drawn.
    pixels: u64,
    of: u64,
    stopped: u64,
    dropped: u64,
    refused: u64,
}

/// Two pictures of a document, as whoever shows it has them.
struct Glass {
    document: Document,
    model: Model,
    /// What is drawn on, and the last whole picture.
    canvas: Picture,
    last: Picture,
    /// Batches since that.
    batches: u64,
}

impl Glass {
    fn new(size: Size) -> Self {
        Self {
            document: Document::new(size, true),
            model: Model::new(size, true),
            canvas: Picture::new(size),
            last: Picture::new(size),
            batches: 0,
        }
    }

    /// Whether the document took it.
    fn batch(&mut self, changes: &[Change], letters: &dyn Letters, keep: bool, when: &str) -> bool {
        let mut next = self.model.clone();
        let fine = next.batch(changes).is_ok();
        let kept = with_ops(changes, |ops| {
            match self.document.prepare(ops, ANY, letters) {
                Ok(prepared) if keep => {
                    prepared.keep();
                    true
                }
                Ok(_) => false,
                Err(refused) => {
                    let dear = matches!(
                        refused,
                        Refused::Over {
                            bound: Bound::Work,
                            ..
                        }
                    );
                    assert!(dear || !fine, "{when}: {refused:?}");
                    false
                }
            }
        });
        if kept {
            assert!(fine, "{when}: the model refuses {changes:?}");
            self.model = next;
            self.batches += 1;
        }
        kept
    }

    fn resize(&mut self, size: Size, letters: &dyn Letters) {
        self.document.resize(size, letters);
        self.model.size = size;
        (self.canvas, self.last) = (Picture::new(size), Picture::new(size));
    }

    /// Begins, with the move if there is one.
    fn begins(&mut self) -> Option<Scroll> {
        if self.document.drawing() || !self.document.damaged() {
            return None;
        }
        self.canvas.clone_from(&self.last);
        let scroll = self.document.begin()?;
        let (to, from) = (scroll.to, scroll.from());
        let all = self.canvas.all();
        assert!(
            !to.is_empty() && all.contains(&to) && all.contains(&from),
            "{scroll:?}"
        );
        for y in to.y0..to.y1 {
            let row = self.last.row(from, y - scroll.by.1).to_vec();
            let at = (y as usize * all.x1 as usize + to.x0 as usize) * 4;
            self.canvas.octets[at..at + row.len()].copy_from_slice(&row);
        }
        Some(scroll)
    }

    /// Goes on with a drawing in pieces of `budget`, for `most` of them. Answers
    /// whether it is done, and then all is as it should be.
    fn paints<L: Glyphs>(
        &mut self,
        tools: &mut Tools<L>,
        others: &mut dyn Glyphs,
        (budget, most): (u32, u64),
        tally: &mut Tally,
        when: &str,
    ) -> bool {
        let plain = copied(self.document.damage());
        let all: u64 = area(self.document.damage().rects());
        if let Some(scroll) = self.begins() {
            tally.joined += u64::from(self.batches > 1);
            tally.up += u64::from(scroll.by.1 < 0);
            tally.down += u64::from(scroll.by.1 > 0);
            tally.aside += u64::from(scroll.by.0 != 0);
            tally.pixels += scroll.to.area();
            tally.of += all;
            tally.moved[0] += 1;
            // All of it is no more than what would have been drawn, and little.
            let touched = copied(&self.document.in_progress());
            assert!(touched <= 2 * plain + 2, "{when}: {touched} of {plain}");
        }
        for piece in 0..most {
            if !self.document.damaged() {
                return true;
            }
            let painted = self
                .document
                .paint(tools, &mut Pads, &mut self.canvas.canvas(), budget);
            assert!(painted.work <= budget + LARGEST as u32, "{when}");
            assert_eq!(self.document.damaged(), !painted.done, "{when}");
            if !painted.done {
                // Whoever drops it now has to know of all that is different.
                let touched = self.document.in_progress();
                self.unchanged_but(touched.rects(), when);
                continue;
            }
            tally.stopped += u64::from(piece > 0);
            tally.drawings += 1;
            self.batches = 0;
            let drawn = painted.drawn;
            assert!(drawn.rects().len() <= DAMAGE);
            self.unchanged_but(drawn.rects(), when);
            self.last.copy(&self.canvas, drawn.rects());
            let whole = draw(&self.model, others, &mut Raster::new().unwrap());
            for (picture, what) in [(&self.canvas, "canvas"), (&self.last, "glass")] {
                let differs = whole.differs(picture);
                assert!(
                    differs.is_none(),
                    "{when}: the {what} differs at {differs:?}, {drawn:?}"
                );
            }
            return true;
        }
        false
    }

    /// Each pixel that differs from the last picture lies in one of these.
    fn unchanged_but(&self, rects: &[PixelRect], when: &str) {
        let width = self.last.size.width as usize;
        for y in 0..self.last.size.height as i32 {
            let line = PixelRect::new(0, y, width as i32, y + 1);
            let (a, b) = (self.last.row(line, y), self.canvas.row(line, y));
            if a == b {
                continue;
            }
            for (x, (a, b)) in (0..).zip(a.chunks(4).zip(b.chunks(4))) {
                let there = rects.iter().any(|r| r.contains(&r_one(x, y)));
                assert!(a == b || there, "{when}: {x}, {y} is outside of {rects:?}");
            }
        }
    }
}

const fn r_one(x: i32, y: i32) -> PixelRect {
    r(x, y, x + 1, y + 1)
}

fn area(rects: &[PixelRect]) -> u64 {
    rects.iter().map(PixelRect::area).sum()
}

fn plain(value: Attribute<'static>) -> Value {
    Value::Plain(value)
}

const fn whole(v: i32) -> Num {
    Num::from_raw(v * 4096)
}

/// How a pad scrolls.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Way {
    Group,
    Texts,
}

const GROUND: Handle = 2_000;
const GROUP: Handle = 2_001;
/// Above and below the rows, and none of theirs.
const OVER: Handle = 2_002;
const UNDER: Handle = 2_003;
/// The first number of a row, of four.
const FIRST: Handle = 4_000;

/// A window with rows of text, as programs have them, and as nobody should.
struct Pad {
    way: Way,
    line: i32,
    rows: i32,
    /// The first row that is seen, and how far the group is to the right.
    top: i32,
    aside: Num,
    /// What was given to the rows up to here.
    given: i32,
    /// Pixels that the group went beside whole rows.
    odd: Num,
    /// Which numbers the rows' texts have.
    text: u64,
    x: i32,
    /// All rows look the same, as those of a console do.
    alike: bool,
    /// How often a row's text is repeated.
    long: usize,
}

impl Pad {
    fn new(r: &mut Random, way: Way, size: Size) -> (Self, Vec<Change>) {
        let line = r.within(9, 24) as i32;
        let mut pad = Self {
            way,
            line,
            rows: (size.height as i32 / line - i32::from(r.one_in(2))).max(1),
            top: 0,
            aside: Num::ZERO,
            given: 0,
            odd: Num::ZERO,
            text: r.next(),
            x: r.within(-9, 20) as i32,
            alike: way == Way::Texts && !r.one_in(4),
            long: r.of(&[1, 1, 2, 6]),
        };
        let mut all = vec![];
        let color = |r: &mut Random| Color::rgb(r.next() as u8, r.next() as u8, r.next() as u8);
        // Mostly a plain ground. Others can't be moved, or only in part.
        if !r.one_in(8) {
            all.push(Change::Create(GROUND, Kind::Rect));
            let mut has = vec![
                Attribute::Width(whole(size.width as i32)),
                Attribute::Height(whole(size.height as i32)),
                Attribute::Fill(Ink::Color(color(r))),
            ];
            match r.next() % 12 {
                0 => has.push(Attribute::Rx(whole(7))),
                1 => has.push(Attribute::FillOpacity(Opacity(0x7000))),
                2 => has.push(Attribute::X(Num::from_raw(2048))),
                3 => has[0] = Attribute::Width(whole(size.width as i32 / 2)),
                4 | 5 => {
                    has.push(Attribute::Stroke(Ink::Color(color(r))));
                    has.push(Attribute::StrokeWidth(whole(2)));
                }
                _ => {}
            }
            all.extend(has.into_iter().map(|v| Change::Set(GROUND, plain(v))));
            all.push(Change::Insert(GROUND, ROOT, None));
        }
        if way == Way::Group {
            all.push(Change::Create(GROUP, Kind::Group));
            all.push(Change::Insert(GROUP, ROOT, None));
        }
        for (element, there) in [(UNDER, r.one_in(4)), (OVER, r.one_in(4))] {
            if !there {
                continue;
            }
            all.push(Change::Create(element, Kind::Rect));
            let has = [
                Attribute::X(whole(r.within(0, size.width.into()) as i32)),
                Attribute::Y(whole(r.within(0, size.height.into()) as i32)),
                Attribute::Width(whole(r.within(1, 60) as i32)),
                Attribute::Height(whole(r.within(1, 60) as i32)),
                Attribute::Fill(Ink::Color(color(r))),
            ];
            all.extend(has.into_iter().map(|v| Change::Set(element, plain(v))));
            let before = (element == UNDER && way == Way::Group).then_some(GROUP);
            all.push(Change::Insert(element, ROOT, before));
        }
        match way {
            Way::Group => all.extend(pad.scrolls(r, 0)),
            Way::Texts => {
                for row in 0..pad.rows {
                    all.extend(pad.row(row, ROOT));
                    // Something between two rows, in the order of drawing.
                    if r.one_in(40) {
                        all.extend(ground(row, size, color(r)));
                    }
                }
            }
        }
        (pad, all)
    }

    /// What the text of a row says. Some have none, and some say the same.
    fn says(&self, row: i32) -> String {
        let mut r = Random(self.text.wrapping_add(row as u64));
        match r.next() % 9 {
            0 => String::new(),
            1 => "again and again".into(),
            _ => random::sentence(&mut r).repeat(self.long),
        }
    }

    fn row(&self, row: i32, into: Handle) -> Vec<Change> {
        let element = FIRST + 4 * row as Handle;
        let mut all = vec![];
        let mut mine = Random(self.text.wrapping_mul(7).wrapping_add(row as u64));
        let set = |element, v| Change::Set(element, plain(v));
        if self.way == Way::Group && mine.one_in(4) {
            // A row with a ground, or with a shape in it.
            let kind = mine.of(&[Kind::Rect, Kind::Rect, Kind::Circle, Kind::Path]);
            let y = row * self.line;
            all.push(Change::Create(element + 1, kind));
            match kind {
                Kind::Rect => all.extend([
                    set(element + 1, Attribute::Y(whole(y))),
                    set(element + 1, Attribute::Width(whole(300))),
                    set(element + 1, Attribute::Height(whole(self.line))),
                ]),
                Kind::Circle => all.extend([
                    set(element + 1, Attribute::Cx(Num::from_raw(33_333))),
                    set(element + 1, Attribute::Cy(whole(y))),
                    set(element + 1, Attribute::R(Num::from_raw(40_000))),
                ]),
                _ => {
                    let at = |x: i32, down: i32| {
                        Point::new(Num::from_raw(x * 1_111), Num::from_raw(y * 4096 + down))
                    };
                    let path = vec![
                        Segment::Move(at(20, 0)),
                        Segment::Quad(at(90, 9_999), at(150, 70_000)),
                        Segment::Line(at(5, 55_555)),
                        Segment::Close,
                    ];
                    all.push(Change::Set(element + 1, Value::Path(path)));
                }
            }
            let fill = Color::rgb(mine.next() as u8, 90, 40);
            all.push(set(element + 1, Attribute::Fill(Ink::Color(fill))));
            all.push(Change::Insert(element + 1, into, None));
        }
        let place = row * self.line + self.line * 3 / 4;
        let color = if self.alike || !mine.one_in(4) {
            Color::rgb(230, 230, 230)
        } else {
            Color::rgb(250, 90, 20)
        };
        all.extend([
            Change::Create(element, Kind::Text),
            set(element, Attribute::X(whole(self.x))),
            set(element, Attribute::Y(whole(place))),
            set(element, Attribute::FontSize(whole(self.line - 3))),
            set(element, Attribute::Fill(Ink::Color(color))),
            Change::Text(element, self.says(row)),
        ]);
        if !self.alike && mine.one_in(6) {
            all.extend([
                Change::Create(element + 2, Kind::Tspan),
                set(
                    element + 2,
                    Attribute::Fill(Ink::Color(Color::rgb(9, 200, 9))),
                ),
                Change::Text(element + 2, random::sentence(&mut mine)),
                Change::Insert(element + 2, element, None),
            ]);
        }
        all.push(Change::Insert(element, into, None));
        all
    }

    /// The changes that bring it on by so many rows.
    fn scrolls(&mut self, r: &mut Random, by: i32) -> Vec<Change> {
        let before = self.top;
        self.top = (self.top + by).max(0);
        let mut all = vec![];
        if self.way == Way::Texts {
            for row in 0..self.rows {
                let text = self.says(row + self.top);
                // As the console does it, or all of them.
                if text != self.says(row + before) || r.one_in(2) {
                    all.push(Change::Text(FIRST + 4 * row as Handle, text));
                }
            }
            return all;
        }
        while self.given < self.top + self.rows {
            all.extend(self.row(self.given, GROUP));
            self.given += 1;
        }
        all.push(self.place(self.top));
        all
    }

    fn place(&self, top: i32) -> Change {
        let down = Num::from_raw(-top * self.line * 4096 + self.odd.raw());
        Change::Set(
            GROUP,
            Value::Transform(vec![Step::Translate(self.aside, down)]),
        )
    }

    /// One change of a pad, as a program makes it.
    fn change(&mut self, r: &mut Random, tally: &mut Tally) -> Vec<Change> {
        if self.way == Way::Group && r.one_in(6) {
            match r.next() % 4 {
                0 => self.aside = Num::from_raw(self.aside.raw() + 4096 * r.within(-9, 9) as i32),
                // No whole pixels.
                1 => self.odd = Num::from_raw(self.odd.raw() + r.within(-9_000, 9_000) as i32),
                _ => {
                    self.odd = Num::from_raw(self.odd.raw() + 4096 * r.within(-9, 9) as i32);
                    tally.odd += 1;
                }
            }
            return vec![self.place(self.top)];
        }
        let by = match r.next() % 12 {
            0..=5 => 1,
            6 | 7 => r.within(1, 6) as i32,
            8 | 9 => -(r.within(1, 4) as i32),
            10 => self.rows + 1,
            _ => self.rows / 2,
        };
        self.scrolls(r, by)
    }
}

/// A plain rectangle over all rows that were made before it, which isn't quite
/// opaque.
fn ground(row: i32, size: Size, color: Color) -> Vec<Change> {
    let element = FIRST + 4 * row as Handle + 3;
    let set = |v| Change::Set(element, plain(v));
    vec![
        Change::Create(element, Kind::Rect),
        set(Attribute::Width(whole(size.width as i32))),
        set(Attribute::Height(whole(size.height as i32))),
        set(Attribute::Fill(Ink::Color(color))),
        set(Attribute::FillOpacity(Opacity(0x4000))),
        Change::Insert(element, ROOT, None),
    ]
}

/// Something else that changes, of the pad or beside it.
fn other(r: &mut Random, pad: &Pad, model: &Model) -> Vec<Change> {
    let row = FIRST + 4 * (pad.top + r.within(0, i64::from(pad.rows)) as i32) as Handle;
    let set = |element, v| {
        let there = model.elements.contains_key(&element);
        there
            .then(|| Change::Set(element, plain(v)))
            .into_iter()
            .collect()
    };
    match r.next() % 9 {
        0 => set(row, Attribute::Fill(Ink::Color(Color::rgb(1, 2, 250)))),
        1 => set(row, Attribute::Visibility(r.of(Visibility::ALL))),
        2 => set(row, Attribute::X(Num::from_raw(r.within(0, 99_999) as i32))),
        3 => set(OVER, Attribute::Y(whole(r.within(-20, 200) as i32))),
        4 => set(GROUND, Attribute::Fill(Ink::Color(Color::rgb(3, 40, 3)))),
        5 if model.elements.contains_key(&row) => vec![Change::Remove(row)],
        6 if model.elements.contains_key(&row) => {
            // The same place among its neighbors, or the last one.
            let into = model.elements[&row].parent.unwrap_or(ROOT);
            vec![Change::Insert(row, into, None)]
        }
        _ => random::touch(r, model),
    }
}

/// Those that still mean something for the model.
fn fitting(model: &Model, changes: Vec<Change>) -> Vec<Change> {
    let mut next = model.clone();
    let mut fine = |c: &Change| next.batch(std::slice::from_ref(c)).is_ok();
    changes.into_iter().filter(|c| fine(c)).collect()
}

fn run<L: Glyphs>(
    seed: u64,
    letters: &dyn Letters,
    tools: &mut Tools<L>,
    others: &mut dyn Glyphs,
    tally: &mut Tally,
) {
    let mut r = Random(seed);
    let side = |r: &mut Random| r.within(60, 260) as u32;
    let size = Size {
        width: side(&mut r),
        height: side(&mut r),
    };
    let way = r.of(&[Way::Group, Way::Texts]);
    let mut glass = Glass::new(size);
    let (mut pad, first) = Pad::new(&mut r, way, size);
    if r.one_in(12) {
        // All of it is turned or another size, with the ground.
        let one = Factor::ONE.raw();
        let step = r.of(&[
            Step::Scale(Factor::from_raw(one * 3 / 2), Factor::from_raw(one * 3 / 2)),
            Step::Rotate(whole(90)),
            Step::Rotate(whole(3)),
        ]);
        let set = Change::Set(GROUND, Value::Transform(vec![step]));
        let _ = glass.batch(&fitting(&glass.model, vec![set]), letters, true, "turned");
    }
    let first = fitting(&glass.model, first);
    glass.batch(&first, letters, true, &format!("seed {seed}, the pad"));
    for round in 0..40 {
        let when = format!("seed {seed}, {way:?}, round {round}");
        if r.one_in(40) {
            let size = Size {
                width: side(&mut r),
                height: side(&mut r),
            };
            glass.resize(size, letters);
        }
        let batches = if r.one_in(3) { r.within(2, 5) } else { 1 };
        for _ in 0..batches {
            let mut changes = vec![];
            if !r.one_in(8) {
                changes = pad.change(&mut r, tally);
            }
            if r.one_in(5) {
                let other = other(&mut r, &pad, &glass.model);
                if r.one_in(2) {
                    changes.extend(other);
                } else {
                    changes.splice(0..0, other);
                }
            }
            let changes = fitting(&glass.model, changes);
            if r.one_in(9) {
                // One that isn't kept, and one that is refused.
                glass.batch(&changes, letters, false, &when);
                let mut bad = changes.clone();
                bad.push(Change::Remove(999_999));
                assert!(!glass.batch(&bad, letters, true, &when));
                tally.refused += 1;
            }
            glass.batch(&changes, letters, true, &when);
            if r.one_in(9) {
                let at = r.within(0, 90) as i32;
                let area = common::r(at, at / 2, at + 30, at + 9);
                // As if somebody had written over it.
                let part = area.intersect(&glass.canvas.all());
                for y in part.y0..part.y1 {
                    let mut canvas = glass.last.canvas();
                    canvas.row(y, part.x0, part.x1).fill([1, 2, 3, 4]);
                }
                glass.document.redraw(area);
            }
        }
        let budget = r.of(&[1, 1, 2, 7, 40, 300, 100_000]);
        let was = tally.moved[0];
        if r.one_in(4) {
            // It is stopped somewhere, and begun again, with another change or
            // without.
            let pieces = r.within(1, 9) as u64;
            glass.paints(tools, others, (budget, pieces), tally, &when);
            if glass.document.drawing() {
                tally.dropped += 1;
                glass.document.drop_paint();
                if r.one_in(2) {
                    let changes = pad.change(&mut r, tally);
                    let changes = fitting(&glass.model, changes);
                    glass.batch(&changes, letters, true, &when);
                }
            }
        }
        let done = glass.paints(tools, others, (budget, 1_000_000), tally, &when);
        assert!(done, "{when}: it never ends");
        // The count of both ways goes to the one of this pad.
        if way == Way::Texts {
            let more = tally.moved[0] - was;
            tally.moved[0] = was;
            tally.moved[1] += more;
        }
    }
}

#[test]
fn a_moved_picture_is_the_one_from_nothing() {
    let mut tally = Tally::default();
    let runs = runs(40);
    let mut inked = Tools::new(Inked::default()).unwrap();
    let mut cells = Tools::new(console()).unwrap();
    for seed in 0..runs {
        if seed % 3 == 0 {
            let (letters, mut others) = (console(), console());
            run(seed, &letters, &mut cells, &mut others, &mut tally);
        } else {
            let mut others = Inked::default();
            run(seed, &Uneven, &mut inked, &mut others, &mut tally);
        }
    }
    println!("{tally:?}");
    // It really moves pixels, in each way and in each direction.
    let some = |n: u64, each: u64| assert!(n > runs * each / 10, "{n}: {tally:?}");
    some(tally.moved[0], 30);
    some(tally.moved[1], 15);
    some(tally.up, 30);
    some(tally.down, 8);
    some(tally.aside, 1);
    some(tally.odd, 2);
    some(tally.joined, 4);
    some(tally.stopped, 20);
    some(tally.dropped, 10);
    some(tally.refused, 10);
    assert!(tally.pixels * 2 > tally.of, "{tally:?}");
}

/// A window as programs have them is moved at each new line, and little of it is
/// drawn.
#[test]
fn a_new_line_draws_little_more_than_the_line() {
    let size = Size {
        width: 640,
        height: 400,
    };
    for way in [Way::Group, Way::Texts] {
        let mut glass = Glass::new(size);
        let mut tools = Tools::new(console()).unwrap();
        let mut pad = Pad {
            way,
            line: 16,
            rows: 25,
            top: 0,
            aside: Num::ZERO,
            given: 0,
            odd: Num::ZERO,
            text: 5,
            x: 4,
            alike: true,
            long: 6,
        };
        let mut r = Random(1);
        let set = |v| Change::Set(GROUND, plain(v));
        let mut first = vec![
            Change::Create(GROUND, Kind::Rect),
            set(Attribute::Width(whole(640))),
            set(Attribute::Height(whole(400))),
            set(Attribute::Fill(Ink::Color(Color::rgb(9, 9, 30)))),
            Change::Insert(GROUND, ROOT, None),
        ];
        if way == Way::Group {
            first.push(Change::Create(GROUP, Kind::Group));
            first.push(Change::Insert(GROUP, ROOT, None));
            first.extend(pad.scrolls(&mut r, 0));
        } else {
            for row in 0..pad.rows {
                first.extend(pad.row(row, ROOT));
            }
        }
        assert!(glass.batch(&first, &console(), true, "the pad"));
        let mut tally = Tally::default();
        let all = (1_000_000, 1);
        assert!(glass.paints(&mut tools, &mut console(), all, &mut tally, "the pad"));
        for (n, by) in [1, 1, 1, 2, 5, -1, -3, 1].into_iter().enumerate() {
            let when = format!("{way:?}, scroll {n}");
            let changes = pad.scrolls(&mut r, by);
            assert!(glass.batch(&changes, &console(), true, &when));
            assert!(glass.begins().is_some(), "{when}: nothing moves");
            let drawn = area(glass.document.to_draw().rects());
            let new = 640 * 16 * u64::from(by.unsigned_abs());
            println!("{when}: {drawn} pixels drawn for {new} new ones");
            assert!(drawn <= 3 * new, "{when}: {:?}", glass.document.to_draw());
            assert!(glass.paints(&mut tools, &mut console(), all, &mut tally, &when));
        }
    }
}

/// What the search takes is counted, and has a bound however many rows there
/// are. For a small thing that moves nothing is looked for.
#[test]
fn the_search_has_a_bound() {
    let size = Size {
        width: 1_024,
        height: 768,
    };
    let mut document = Document::new(size, true);
    let mut change = |changes: &[Change]| {
        let before = document.steps();
        with_ops(changes, |ops| {
            document.prepare(ops, ANY, &console()).unwrap().keep();
        });
        let moves = document.begin().is_some();
        document.drop_paint();
        (document.steps() - before, moves)
    };
    let rows = 1_500;
    let set = |element, v| Change::Set(element, plain(v));
    let mut first = vec![
        Change::Create(GROUND, Kind::Rect),
        set(GROUND, Attribute::Width(whole(6))),
        set(GROUND, Attribute::Height(whole(12))),
        Change::Insert(GROUND, ROOT, None),
    ];
    let says = |row: i32| format!("{} the same words {}", row % 7, "x".repeat(90));
    for row in 0..rows {
        let element = FIRST + row as Handle;
        first.extend([
            Change::Create(element, Kind::Text),
            set(element, Attribute::Y(whole(row * 13))),
            Change::Text(element, says(row)),
            Change::Insert(element, ROOT, None),
        ]);
    }
    change(&first);
    // A cursor that moves takes no more steps than one that gets a color.
    let ink = Attribute::Fill(Ink::Color(Color::rgb(1, 200, 3)));
    let (colored, _) = change(&[set(GROUND, ink)]);
    let (steps, moves) = change(&[set(GROUND, Attribute::X(whole(9)))]);
    println!("a cursor: {steps} steps, and {colored} for a color");
    assert!(steps <= colored && !moves, "{steps} of {colored}");
    // All of the texts.
    let texts: Vec<_> = (0..rows)
        .map(|row| Change::Text(FIRST + row as Handle, says(row + 1)))
        .collect();
    let (steps, _) = change(&texts);
    let octets: usize = (0..rows).map(|row| says(row).len()).sum();
    // To read them, to lay them out, to find what is the same, and the damage.
    let plain = 4 * (octets as u64 / 16) + 40 * rows as u64;
    let search = 4 * SEARCH + 4 * rows as u64;
    println!("all texts: {steps} steps, {plain} and {search} at the most");
    assert!(steps < plain + search, "{steps}");
}
