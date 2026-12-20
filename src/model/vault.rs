//! Vault collection, folders, filtering, and sorting.

use serde::{Deserialize, Serialize};

use super::{comparison_key, has_no_visible_identity, ItemKind, VaultItem, UNKNOWN_REVISION};

/// A vault folder.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct Folder {
    /// Stable id.
    pub id: String,
    /// Display name.
    pub name: String,
}

/// A filter over the vault, as the sidebar expresses it.
#[derive(Clone, Debug, PartialEq, Eq, Default)]
pub enum Filter {
    /// Everything.
    #[default]
    All,
    /// Starred items only.
    Favorites,
    /// Items whose kind is `kind`.
    Kind(ItemKind),
    /// Items in folder `id`.
    Folder(String),
    /// Items with no folder.
    NoFolder,
}

impl Filter {
    /// Whether `item` passes this filter.
    pub fn accepts(&self, item: &VaultItem) -> bool {
        match self {
            Self::All => true,
            Self::Favorites => item.favorite,
            Self::Kind(kind) => item.kind() == *kind,
            Self::Folder(id) => item.folder_id.as_deref() == Some(id.as_str()),
            Self::NoFolder => item.folder_id.is_none(),
        }
    }

    /// The filter's label for the UI.
    pub fn label(&self, folders: &[Folder]) -> String {
        match self {
            Self::All => "すべてのアイテム".to_string(),
            Self::Favorites => "お気に入り".to_string(),
            Self::Kind(kind) => kind.label().to_string(),
            Self::Folder(id) => folders
                .iter()
                .find(|folder| folder.id == *id)
                .map_or_else(|| "(不明なフォルダ)".to_string(), |f| f.name.clone()),
            Self::NoFolder => "フォルダなし".to_string(),
        }
    }
}

/// How the item list is ordered.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Default)]
pub enum SortKey {
    /// By name, A→Z.
    #[default]
    NameAsc,
    /// By name, Z→A.
    NameDesc,
    /// Most recently modified first.
    RecentlyModified,
    /// By kind, then name.
    Kind,
}

impl SortKey {
    /// The next key in the cycle (for the UI's "sort" button).
    pub const fn next(self) -> Self {
        match self {
            Self::NameAsc => Self::NameDesc,
            Self::NameDesc => Self::RecentlyModified,
            Self::RecentlyModified => Self::Kind,
            Self::Kind => Self::NameAsc,
        }
    }

    /// The key's label.
    pub const fn label(self) -> &'static str {
        match self {
            Self::NameAsc => "名前 ↑",
            Self::NameDesc => "名前 ↓",
            Self::RecentlyModified => "更新が新しい順",
            Self::Kind => "種類",
        }
    }
}

/// The vault itself.
#[derive(Clone, Debug, Default)]
pub struct Vault {
    /// All items.
    pub items: Vec<VaultItem>,
    /// All folders.
    pub folders: Vec<Folder>,
}

impl Vault {
    /// An empty, locked vault.
    pub fn new() -> Self {
        Self::default()
    }

    /// Number of items.
    pub fn len(&self) -> usize {
        self.items.len()
    }

    /// Whether there are no items.
    pub fn is_empty(&self) -> bool {
        self.items.is_empty()
    }

    /// The folder name for `id`, if it exists.
    pub fn folder_name(&self, id: &str) -> Option<&str> {
        self.folders
            .iter()
            .find(|folder| folder.id == id)
            .map(|folder| folder.name.as_str())
    }

    /// How many items sit in each folder.
    pub fn folder_counts(&self) -> Vec<(String, usize)> {
        self.folders
            .iter()
            .map(|folder| {
                let count = self
                    .items
                    .iter()
                    .filter(|item| item.folder_id.as_deref() == Some(folder.id.as_str()))
                    .count();
                (folder.id.clone(), count)
            })
            .collect()
    }

    /// How many items of each kind exist.
    pub fn kind_counts(&self) -> Vec<(ItemKind, usize)> {
        [
            ItemKind::Login,
            ItemKind::SecureNote,
            ItemKind::Card,
            ItemKind::Identity,
            ItemKind::SshKey,
        ]
        .into_iter()
        .map(|kind| {
            let count = self.items.iter().filter(|item| item.kind() == kind).count();
            (kind, count)
        })
        .collect()
    }

    /// How many favorites exist.
    pub fn favorite_count(&self) -> usize {
        self.items.iter().filter(|item| item.favorite).count()
    }

    /// The items passing `filter` and matching `query`, in `sort` order.
    ///
    /// A blank (or whitespace-only) query keeps every filtered item visible.
    /// A non-blank query with no visible content — for example one made only
    /// of whitespace and Unicode `Cf` format characters, or one made only of
    /// bare combining marks — matches nothing instead of every item.
    /// `has_no_visible_identity` is the shared rule used by search and
    /// duplicate detection; the TOTP badge uses the narrower
    /// `credential_is_blank` check.
    pub fn view(&self, filter: &Filter, query: &str, sort: SortKey) -> Vec<&VaultItem> {
        let trimmed = query.trim();
        let needle = comparison_key(trimmed);
        let mut matched: Vec<&VaultItem> = self
            .items
            .iter()
            .filter(|item| filter.accepts(item))
            .filter(|item| {
                if trimmed.is_empty() {
                    // Blank/whitespace-only query: keep the long-standing
                    // "every item is visible" behaviour.
                    true
                } else if has_no_visible_identity(query) {
                    // Non-blank but no visible identifier (e.g. U+200B on its
                    // own, Cf separated by internal whitespace, or a mark-only
                    // decoration): this is not a blank query and must not fall
                    // through to the empty-needle branch. The same rule guards
                    // `matches_query` and `duplicate_names`.
                    false
                } else {
                    item.matches_query(&needle)
                }
            })
            .collect();
        matched.sort_by(|a, b| compare(a, b, sort));
        matched
    }

    /// Items whose URIs match `page`, best (favorite, then newest) first.
    pub fn matches_page(&self, page: &str, opts: &openwarden::MatchOptions) -> Vec<&VaultItem> {
        let mut matched: Vec<&VaultItem> = self
            .items
            .iter()
            .filter(|item| item.matches_page(page, opts))
            .collect();
        matched.sort_by(|a, b| {
            b.favorite
                .cmp(&a.favorite)
                .then_with(|| b.revision_date.cmp(&a.revision_date))
                // Use the same folded name key as `compare` and fall back to
                // the id so equal names order deterministically instead of
                // depending on the input order.
                .then_with(|| {
                    comparison_key(&a.name)
                        .cmp(&comparison_key(&b.name))
                        .then_with(|| a.id.cmp(&b.id))
                })
        });
        matched
    }

    /// Find an item by id.
    pub fn item(&self, id: &str) -> Option<&VaultItem> {
        self.items.iter().find(|item| item.id == id)
    }

    /// Toggle the favorite flag; returns the new value.
    pub fn toggle_favorite(&mut self, id: &str) -> Option<bool> {
        let item = self.items.iter_mut().find(|item| item.id == id)?;
        item.favorite = !item.favorite;
        Some(item.favorite)
    }

    /// Move an item into `folder` (`None` = no folder).
    pub fn set_folder(&mut self, id: &str, folder: Option<String>) -> bool {
        match self.items.iter_mut().find(|item| item.id == id) {
            Some(item) => {
                item.folder_id = folder;
                true
            }
            None => false,
        }
    }

    /// Add or replace an item, preserving the previous revision when the
    /// caller left `revision_date` at zero.
    pub fn upsert(&mut self, item: VaultItem) {
        match self
            .items
            .iter_mut()
            .find(|existing| existing.id == item.id)
        {
            Some(existing) => {
                let revision = if item.revision_date == UNKNOWN_REVISION {
                    existing.revision_date
                } else {
                    item.revision_date
                };
                *existing = VaultItem {
                    revision_date: revision,
                    ..item
                };
            }
            None => self.items.push(item),
        }
    }

    /// Remove an item, returning whether it existed.
    pub fn remove(&mut self, id: &str) -> bool {
        let before = self.items.len();
        self.items.retain(|item| item.id != id);
        before != self.items.len()
    }

    /// Duplicate names (NFKD-equivalent and case-insensitive), each with its
    /// item ids. Blank names are ignored: an unnamed item is not a duplicate
    /// of every other unnamed item. A name made only of invisible Unicode
    /// `Cf` characters (for example a zero-width space) counts as blank too,
    /// including when whitespace sits between the format characters; the
    /// shared `has_no_visible_identity` rule decides, so two such items must
    /// not be reported as duplicates of each other. The same applies to a name
    /// made only of Unicode marks (`Mn`/`Me`/`Mc`, such as a combining accent
    /// or an enclosing circle), including when whitespace sits between the
    /// marks: with no base character they render as decoration, not as a name.
    /// A mark following an ordinary base letter stays significant.
    pub fn duplicate_names(&self) -> Vec<(String, Vec<String>)> {
        let mut groups: Vec<(String, Vec<String>)> = Vec::new();
        for item in &self.items {
            // Trim lives in `comparison_key`, shared with `compare` (sort) and
            // `matches_page`, so all three paths fold the same padded name.
            let key = comparison_key(&item.name);
            // Whitespace between marks renders nothing either, so a mark-only
            // name with internal spaces is still decoration, not a name. The
            // shared helper keeps this rule identical to the query paths.
            if has_no_visible_identity(&item.name) {
                continue;
            }
            match groups.iter_mut().find(|(name, _)| *name == key) {
                Some((_, ids)) => {
                    if !ids.contains(&item.id) {
                        ids.push(item.id.clone());
                    }
                }
                None => groups.push((key, vec![item.id.clone()])),
            }
        }
        groups.retain(|(_, ids)| ids.len() > 1);
        groups
    }
}

pub(super) fn compare(a: &VaultItem, b: &VaultItem, sort: SortKey) -> std::cmp::Ordering {
    let by_name = comparison_key(&a.name)
        .cmp(&comparison_key(&b.name))
        .then_with(|| a.id.cmp(&b.id));
    match sort {
        SortKey::NameAsc => by_name,
        SortKey::NameDesc => by_name.reverse(),
        SortKey::RecentlyModified => b.revision_date.cmp(&a.revision_date).then(by_name),
        SortKey::Kind => a.kind().to_wire().cmp(&b.kind().to_wire()).then(by_name),
    }
}
