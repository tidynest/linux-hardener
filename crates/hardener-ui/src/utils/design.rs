//! The designs a person can pick in Settings, and the one place that applies
//! and stores the choice.
//!
//! A design is the whole look: Layout, type, shape and drawn parts. A theme is
//! only its colours, so every design works with every theme. The markup of the
//! pages is shared. A design changes it through its stylesheet under
//! `designs/` and through the slots in [`crate::designs`].

/// Every selectable design. The first one is what a new user sees.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub enum Design {
    #[default]
    StarFort,
    StripBoard,
    FrontPanel,
    PlainLetter,
    TemperedSteel,
}

impl Design {
    pub const ALL: [Design; 5] = [
        Design::StarFort,
        Design::StripBoard,
        Design::FrontPanel,
        Design::PlainLetter,
        Design::TemperedSteel,
    ];

    /// The `data-design` value on `<html>` and the stored preference. An id
    /// never changes, because a saved choice holds it.
    pub fn id(self) -> &'static str {
        match self {
            Design::StarFort => "star-fort",
            Design::StripBoard => "strip-board",
            Design::FrontPanel => "front-panel",
            Design::PlainLetter => "plain-letter",
            Design::TemperedSteel => "tempered-steel",
        }
    }

    pub fn name(self) -> &'static str {
        match self {
            Design::StarFort => "Star Fort",
            Design::StripBoard => "Strip Board",
            Design::FrontPanel => "Front Panel",
            Design::PlainLetter => "Plain Letter",
            Design::TemperedSteel => "Tempered Steel",
        }
    }

    /// One line under the name in Settings.
    pub fn summary(self) -> &'static str {
        match self {
            Design::StarFort => {
                "Your machine as a fortress plan. Findings are breaches in the wall."
            }
            Design::StripBoard => "Paper strips on a control board, sorted by what needs doing.",
            Design::FrontPanel => {
                "A laboratory instrument with a needle meter and rocker switches."
            }
            Design::PlainLetter => "Plain sentences you can press to change.",
            Design::TemperedSteel => "Flat steel plates in the colours of heated metal.",
        }
    }

    pub fn from_id(id: &str) -> Option<Design> {
        Design::ALL.into_iter().find(|design| design.id() == id)
    }
}

/// Sets `<html data-design>`, which every design stylesheet is scoped to.
pub fn apply_design(design: Design) {
    if let Some(root) = web_sys::window()
        .and_then(|w| w.document())
        .and_then(|d| d.document_element())
    {
        let _ = root.set_attribute("data-design", design.id());
    }
}

/// The stored choice. An unknown or absent value yields `None`.
pub fn get_stored_design() -> Option<Design> {
    web_sys::window()
        .and_then(|w| w.local_storage().ok().flatten())
        .and_then(|storage| storage.get_item("design").ok().flatten())
        .and_then(|id| Design::from_id(&id))
}

pub fn store_design(design: Design) {
    if let Some(storage) = web_sys::window().and_then(|w| w.local_storage().ok().flatten()) {
        let _ = storage.set_item("design", design.id());
    }
}

#[cfg(test)]
mod tests;
