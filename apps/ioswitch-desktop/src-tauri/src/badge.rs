//! 受管终端的标识：标签页标题写节点名，提示符前面加国家代码和编号，例如 `US01`

/// 节点名里常见的国家和地区。同时匹配到几个时取最长的，例如“印度尼西亚”不算“印度”
const PLACES: &[(&str, &str)] = &[
    ("美国", "US"),
    ("日本", "JP"),
    ("香港", "HK"),
    ("台湾", "TW"),
    ("新加坡", "SG"),
    ("狮城", "SG"),
    ("韩国", "KR"),
    ("英国", "GB"),
    ("德国", "DE"),
    ("法国", "FR"),
    ("加拿大", "CA"),
    ("澳大利亚", "AU"),
    ("澳洲", "AU"),
    ("新西兰", "NZ"),
    ("俄罗斯", "RU"),
    ("印度", "IN"),
    ("印度尼西亚", "ID"),
    ("印尼", "ID"),
    ("荷兰", "NL"),
    ("土耳其", "TR"),
    ("巴西", "BR"),
    ("阿根廷", "AR"),
    ("墨西哥", "MX"),
    ("智利", "CL"),
    ("马来西亚", "MY"),
    ("泰国", "TH"),
    ("越南", "VN"),
    ("菲律宾", "PH"),
    ("柬埔寨", "KH"),
    ("澳门", "MO"),
    ("意大利", "IT"),
    ("西班牙", "ES"),
    ("葡萄牙", "PT"),
    ("瑞士", "CH"),
    ("瑞典", "SE"),
    ("挪威", "NO"),
    ("芬兰", "FI"),
    ("丹麦", "DK"),
    ("爱尔兰", "IE"),
    ("奥地利", "AT"),
    ("比利时", "BE"),
    ("波兰", "PL"),
    ("乌克兰", "UA"),
    ("以色列", "IL"),
    ("阿联酋", "AE"),
    ("迪拜", "AE"),
    ("沙特", "SA"),
    ("南非", "ZA"),
    ("埃及", "EG"),
    ("尼日利亚", "NG"),
    ("巴基斯坦", "PK"),
    ("哈萨克斯坦", "KZ"),
    ("蒙古", "MN"),
    ("United States", "US"),
    ("Japan", "JP"),
    ("Hong Kong", "HK"),
    ("Taiwan", "TW"),
    ("Singapore", "SG"),
    ("Korea", "KR"),
    ("United Kingdom", "GB"),
    ("Germany", "DE"),
    ("France", "FR"),
    ("Canada", "CA"),
    ("Australia", "AU"),
];

const FLAG_LETTERS: std::ops::RangeInclusive<char> = '\u{1F1E6}'..='\u{1F1FF}';

/// 标签页标题里的节点名：去掉打头的国旗，例如“🇺🇸 美国01”写成“美国01”。
/// wt.exe 把分号当成命令分隔符，换成空格
pub fn title(node: &str) -> String {
    node.trim_start_matches(|c: char| {
        FLAG_LETTERS.contains(&c) || c == '\u{FE0F}' || c.is_whitespace()
    })
    .replace(';', " ")
    .trim()
    .to_string()
}

/// 提示符前面的标识。认得国家时写国家代码加节点名里的第一个编号，例如“US01”。
/// 不用国旗：Windows 的字体画不出国旗，终端里只显示一个方框。
/// 认不出来就写节点名。只留字母、数字和 `-_.`，cmd 和 bash 里都不用转义
pub fn prompt(node: &str) -> String {
    let number = number(node).unwrap_or_default();
    match country(node) {
        Some(code) => code + number,
        None => node
            .chars()
            .filter(|c| c.is_alphanumeric() || "-_.".contains(*c))
            .take(16)
            .collect(),
    }
}

/// 节点编号：第一段不是倍率也不是小数的数字。“2x 台湾 02”“美国01 | 0.5x”里分别是 02、01
fn number(node: &str) -> Option<&str> {
    let bytes = node.as_bytes();
    let mut at = 0;
    while at < bytes.len() {
        if !bytes[at].is_ascii_digit() {
            at += 1;
            continue;
        }
        let start = at;
        while at < bytes.len() && bytes[at].is_ascii_digit() {
            at += 1;
        }
        let before = start.checked_sub(1).map(|i| bytes[i]);
        let after = node[at..].chars().next();
        let rate = matches!(after, Some('x' | 'X' | '×' | '倍' | '.')) || before == Some(b'.');
        if !rate {
            return Some(&node[start..at]);
        }
    }
    None
}

/// 国家代码。节点名里自带国旗就从国旗换算，没有就按国家名找
fn country(node: &str) -> Option<String> {
    let chars: Vec<char> = node.chars().collect();
    if let Some(pair) = chars
        .windows(2)
        .find(|pair| pair.iter().all(|c| FLAG_LETTERS.contains(c)))
    {
        return pair
            .iter()
            .map(|c| char::from_u32(*c as u32 - 0x1F1E6 + 'A' as u32))
            .collect();
    }
    let lower = node.to_lowercase();
    PLACES
        .iter()
        .filter(|(name, _)| lower.contains(&name.to_lowercase()))
        .max_by_key(|(name, _)| name.chars().count())
        .map(|(_, code)| code.to_string())
}

#[cfg(test)]
mod tests {
    use super::{prompt, title};

    #[test]
    fn country_and_number_from_node_name() {
        assert_eq!(prompt("🇺🇸 美国01"), "US01");
        assert_eq!(prompt("美国01"), "US01");
        assert_eq!(prompt("🇯🇵 东京 03"), "JP03");
        assert_eq!(prompt("IPLC-日本 02 | 0.5x"), "JP02");
        assert_eq!(prompt("印度尼西亚 3"), "ID3");
        assert_eq!(prompt("Hong Kong"), "HK");
        assert_eq!(prompt("2x 台湾 02"), "TW02");
        assert_eq!(prompt("美国 0.5x 03"), "US03");
        assert_eq!(prompt("日本 1.5倍"), "JP");
        assert_eq!(prompt("家里 & 公司$"), "家里公司");
    }

    #[test]
    fn title_drops_leading_flag() {
        assert_eq!(title("🇺🇸 美国01"), "美国01");
        assert_eq!(title("美国01"), "美国01");
        assert_eq!(title("a;b"), "a b");
    }
}
