use serde::{Deserialize, Serialize};
use std::collections::HashSet;

use super::Event;

/// Subscription filter (NIP-01)
#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct Filter {
    /// Event IDs to match
    #[serde(skip_serializing_if = "Option::is_none")]
    pub ids: Option<Vec<String>>,

    /// Authors (public keys) to match
    #[serde(skip_serializing_if = "Option::is_none")]
    pub authors: Option<Vec<String>>,

    /// Event kinds to match
    #[serde(skip_serializing_if = "Option::is_none")]
    pub kinds: Option<Vec<u16>>,

    /// Events created after this timestamp
    #[serde(skip_serializing_if = "Option::is_none")]
    pub since: Option<u64>,

    /// Events created before this timestamp
    #[serde(skip_serializing_if = "Option::is_none")]
    pub until: Option<u64>,

    /// Maximum number of events to return
    #[serde(skip_serializing_if = "Option::is_none")]
    pub limit: Option<usize>,

    /// Tag filter: #e (event references)
    #[serde(rename = "#e", skip_serializing_if = "Option::is_none")]
    pub e_tags: Option<Vec<String>>,

    /// Tag filter: #p (pubkey references)
    #[serde(rename = "#p", skip_serializing_if = "Option::is_none")]
    pub p_tags: Option<Vec<String>>,
}

impl Filter {
    /// Check if an event matches this filter
    pub fn matches(&self, event: &Event) -> bool {
        // Check IDs (prefix match)
        if let Some(ids) = &self.ids {
            if !ids.iter().any(|id| event.id.starts_with(id)) {
                return false;
            }
        }

        // Check authors (prefix match)
        if let Some(authors) = &self.authors {
            if !authors.iter().any(|a| event.pubkey.starts_with(a)) {
                return false;
            }
        }

        // Check kinds
        if let Some(kinds) = &self.kinds {
            if !kinds.contains(&event.kind) {
                return false;
            }
        }

        // Check since
        if let Some(since) = self.since {
            if event.created_at < since {
                return false;
            }
        }

        // Check until
        if let Some(until) = self.until {
            if event.created_at > until {
                return false;
            }
        }

        // Check #e tags
        if let Some(e_tags) = &self.e_tags {
            let event_e_tags: HashSet<_> = event
                .tags
                .iter()
                .filter(|t| t.first().map(|s| s.as_str()) == Some("e"))
                .filter_map(|t| t.get(1))
                .collect();
            if !e_tags.iter().any(|t| event_e_tags.contains(t)) {
                return false;
            }
        }

        // Check #p tags
        if let Some(p_tags) = &self.p_tags {
            let event_p_tags: HashSet<_> = event
                .tags
                .iter()
                .filter(|t| t.first().map(|s| s.as_str()) == Some("p"))
                .filter_map(|t| t.get(1))
                .collect();
            if !p_tags.iter().any(|t| event_p_tags.contains(t)) {
                return false;
            }
        }

        true
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn make_event(kind: u16, pubkey: &str) -> Event {
        Event {
            id: "abc123".to_string(),
            pubkey: pubkey.to_string(),
            created_at: 1000,
            kind,
            tags: vec![],
            content: "test".to_string(),
            sig: "sig".to_string(),
        }
    }

    #[test]
    fn test_filter_kinds() {
        let filter = Filter {
            kinds: Some(vec![1, 2]),
            ..Default::default()
        };

        assert!(filter.matches(&make_event(1, "pub")));
        assert!(filter.matches(&make_event(2, "pub")));
        assert!(!filter.matches(&make_event(3, "pub")));
    }

    #[test]
    fn test_filter_authors() {
        let filter = Filter {
            authors: Some(vec!["abc".to_string()]),
            ..Default::default()
        };

        assert!(filter.matches(&make_event(1, "abc123")));
        assert!(!filter.matches(&make_event(1, "def456")));
    }
}
