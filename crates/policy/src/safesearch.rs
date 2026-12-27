//! Search engines that offer a filtered version under another name.
//!
//! Only names that the providers themselves document, read on 27 December 2026:
//! - Google: support.google.com/websearch/answer/186669 and www.google.com/supported_domains
//! - YouTube: support.google.com/a/answer/6214622
//! - Bing: support.microsoft.com, "Blocking adult content with SafeSearch or blocking chat"
//! - DuckDuckGo: duckduckgo.com/duckduckgo-help-pages/features/safe-search

use pacod_gate_wire::Name;

/// What is filtered.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum SafeSearch {
    /// Google, Bing and DuckDuckGo.
    Search,
    /// YouTube in its strict mode.
    YoutubeStrict,
    /// YouTube in its moderate mode.
    YoutubeModerate,
}

/// The endings of all names of Google's search.
const GOOGLE: &str = "\
    com ad ae com.af com.ag al am co.ao com.ar as at com.au az ba com.bd be bf bg com.bh bi bj com.bn com.bo \
    com.br bs bt co.bw by com.bz ca cd cf cg ch ci co.ck cl cm cn com.co co.cr com.cu cv com.cy cz de dj dk \
    dm com.do dz com.ec ee com.eg es com.et fi com.fj fm fr ga ge gg com.gh com.gi gl gm gr com.gt gy com.hk \
    hn hr ht hu co.id ie co.il im co.in iq is it je com.jm jo co.jp co.ke com.kh ki kg co.kr com.kw kz la \
    com.lb li lk co.ls lt lu lv com.ly co.ma md me mg mk ml com.mm mn com.mt mu mv mw com.mx com.my co.mz \
    com.na com.ng com.ni ne nl no com.np nr nu co.nz com.om com.pa com.pe com.pg com.ph com.pk pl pn com.pr \
    ps pt com.py com.qa ro ru rw com.sa com.sb sc se com.sg sh si sk com.sl sn so sm sr st com.sv td tg co.th \
    com.tj tl tm tn to com.tr tt com.tw co.tz com.ua co.ug co.uk com.uy co.uz com.vc co.ve co.vi com.vn vu ws \
    rs co.za co.zm co.zw cat";
const SEARCH: [(&str, &str); 3] = [
    ("www.bing.com", "strict.bing.com"),
    ("edgeservices.bing.com", "strict.bing.com"),
    ("duckduckgo.com", "safe.duckduckgo.com"),
];
const YOUTUBE: [&str; 5] = [
    "www.youtube.com",
    "m.youtube.com",
    "youtubei.googleapis.com",
    "youtube.googleapis.com",
    "www.youtube-nocookie.com",
];

/// Each name with the one it is redirected to.
pub(crate) fn names(kind: SafeSearch) -> Vec<(Name, Name)> {
    let youtube = |target: &str| YOUTUBE.map(|name| (name.to_string(), target.to_string())).to_vec();
    let names = match kind {
        SafeSearch::Search => {
            let google = GOOGLE.split_whitespace();
            let google =
                google.map(|ending| (format!("www.google.{ending}"), "forcesafesearch.google.com".to_string()));
            google.chain(SEARCH.map(|(name, target)| (name.to_string(), target.to_string()))).collect()
        }
        SafeSearch::YoutubeStrict => youtube("restrict.youtube.com"),
        SafeSearch::YoutubeModerate => youtube("restrictmoderate.youtube.com"),
    };
    let parse = |(name, target): (String, String)| Some((Name::from_text(&name).ok()?, Name::from_text(&target).ok()?));
    names.into_iter().filter_map(parse).collect()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn every_name_is_valid_and_leads_elsewhere() {
        let names = names(SafeSearch::Search);
        assert_eq!(names.len(), GOOGLE.split_whitespace().count() + SEARCH.len());
        assert!(names.iter().all(|(name, target)| !names.iter().any(|(other, _)| other == target) && name != target));
    }
}
