use std::collections::HashMap;

/// The most frequent things among any number, in memory of fixed size ("Space-Saving", Metwally and
/// others, 2005). A count can be too high by as much as the smallest count in the list, never too low.
#[derive(Clone, Debug)]
pub struct Top {
    size: usize,
    places: HashMap<Box<[u8]>, usize>,
    entries: Vec<(Box<[u8]>, u64)>,
}

impl Top {
    /// Remembers this many things.
    pub fn new(size: usize) -> Top {
        Top { size: size.max(1), places: HashMap::new(), entries: Vec::new() }
    }

    /// Counts one more of these.
    pub fn add(&mut self, key: &[u8]) {
        if let Some(&place) = self.places.get(key) {
            self.entries[place].1 += 1;
            return;
        }
        if self.entries.len() < self.size {
            self.places.insert(key.into(), self.entries.len());
            self.entries.push((key.into(), 1));
            return;
        }
        // The new one takes the place of the rarest one and inherits its count.
        let rarest = self.entries.iter().enumerate().min_by_key(|(_, (_, count))| *count);
        if let Some((place, _)) = rarest {
            let (old, count) = &mut self.entries[place];
            self.places.remove(old);
            *old = key.into();
            *count += 1;
            self.places.insert(key.into(), place);
        }
    }

    /// The most frequent ones, the first one first.
    pub fn first(&self, count: usize) -> Vec<(&[u8], u64)> {
        let mut sorted: Vec<_> = self.entries.iter().map(|(key, count)| (&key[..], *count)).collect();
        sorted.sort_by_key(|(_, count)| std::cmp::Reverse(*count));
        sorted.truncate(count);
        sorted
    }
}

#[cfg(test)]
mod tests {
    use super::Top;

    #[test]
    fn frequent_things_stay_in_a_flood_of_rare_ones() {
        let mut top = Top::new(100);
        for number in 0..50_000u32 {
            top.add(&number.to_le_bytes());
            if number % 10 == 0 {
                top.add(b"often");
            }
            if number % 20 == 0 {
                top.add(b"less often");
            }
        }
        let first = top.first(2);
        assert_eq!([first[0].0, first[1].0], [&b"often"[..], b"less often"]);
        assert!((5000..=5600).contains(&first[0].1), "{}", first[0].1);
        assert_eq!((top.entries.len(), top.places.len()), (100, 100));
    }
}
