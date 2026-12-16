//! Read-only projection of a scanner snapshot. All commands use scanner
//! indices, never the display order, visible row number, or a shortened path.
use std::{collections::BTreeMap, rc::Rc};
use wcleaner_scanner::review::Item;

#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub(super) enum Row {
    Parent(usize),
    Leaf(usize, bool),
}

#[derive(Default)]
pub(super) struct Evidence {
    groups: Vec<Group>,
    pub rows: Rc<Vec<Row>>,
    pub cursor: Option<usize>,
    pub options: bool,
    pub search: Option<String>,
    pub no_match: bool,
}

struct Group {
    entries: Vec<usize>,
    collapsed: bool,
}

impl Evidence {
    pub fn new(items: &[Item]) -> Self {
        let mut paths = BTreeMap::<&str, Vec<usize>>::new();
        for (i, item) in items.iter().enumerate() {
            paths.entry(&item.parent).or_default().push(i);
        }
        let mut this = Self::default();
        for mut entries in paths.into_values() {
            entries.sort_by_key(|i| &items[*i].name);
            this.groups.push(Group {
                entries,
                collapsed: false,
            });
        }
        this.refresh();
        this
    }

    fn refresh(&mut self) {
        let mut rows = Vec::new();
        for (group, data) in self.groups.iter().enumerate() {
            rows.push(Row::Parent(group));
            if !data.collapsed {
                for (n, &i) in data.entries.iter().enumerate() {
                    rows.push(Row::Leaf(i, n + 1 == data.entries.len()));
                }
            }
        }
        self.rows = Rc::new(rows);
    }

    pub fn group(&self, n: usize) -> (usize, usize, bool) {
        let group = &self.groups[n];
        (group.entries[0], group.entries.len(), group.collapsed)
    }

    pub fn toggle_parent(&mut self, n: usize) {
        let Some(group) = self.groups.get_mut(n) else {
            return;
        };
        group.collapsed = !group.collapsed;
        // No hidden target for F7 or Exclude. Checks belong to Review and
        // deliberately survive a collapse.
        if self
            .cursor
            .is_some_and(|index| group.entries.contains(&index))
        {
            self.cursor = None;
        }
        self.refresh();
    }

    pub fn position(&self) -> Option<usize> {
        let index = self.cursor?;
        self.rows
            .iter()
            .position(|r| matches!(r, Row::Leaf(i, _) if *i == index))
    }

    pub fn inspect(&mut self, index: Option<usize>) {
        self.options = false;
        self.no_match = false;
        self.cursor = index;
    }

    pub fn step(&mut self, forward: bool) {
        let current = self.position();
        let leaf = |r: &Row| match r {
            Row::Leaf(i, _) => Some(*i),
            _ => None,
        };
        let next = if forward {
            self.rows[current.map_or(0, |n| n + 1)..]
                .iter()
                .find_map(leaf)
        } else {
            self.rows[..current.unwrap_or(self.rows.len())]
                .iter()
                .rev()
                .find_map(leaf)
        };
        if next.is_some() {
            self.inspect(next);
        }
    }

    // Find, not filter: F8 always means all eligible leaves in this tree.
    pub fn find(&mut self, items: &[Item], query: String) {
        let needle = query.trim().to_lowercase();
        self.search = Some(query);
        if needle.is_empty() {
            self.no_match = false;
            return;
        }
        let mut first = None;
        let mut after = self.cursor.is_none();
        let mut found = None;
        'paths: for (n, group) in self.groups.iter().enumerate() {
            for &i in &group.entries {
                let item = &items[i];
                if item.name.to_lowercase().contains(&needle)
                    || item.parent.to_lowercase().contains(&needle)
                {
                    first.get_or_insert((n, i));
                    if after {
                        found = Some((n, i));
                        break 'paths;
                    }
                }
                after |= self.cursor == Some(i);
            }
        }
        if let Some((n, i)) = found.or(first) {
            if self.groups[n].collapsed {
                self.toggle_parent(n);
            }
            self.inspect(Some(i));
        } else {
            self.inspect(None);
            self.no_match = true;
        }
    }
}
