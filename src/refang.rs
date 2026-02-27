use regex::Regex;

pub fn refang(input: &str) -> Result<String, String> {
    let mut output = input.to_lowercase();

    let scheme_re = Regex::new(r"^(?i)(?:hxxp|nsfw|evil|meow)").unwrap();
    output = scheme_re.replace(&output, "http").to_string();

    output = output.replace("[.]", ".");
    output = output.replace("(.)", ".");
    output = output.replace("<.>", ".");

    let dot_re = Regex::new(r"(?i)[\[<(]dot[\]>)]").unwrap();
    output = dot_re.replace_all(&output, ".").to_string();

    output = output.replace("[//]", "//");
    output = output.replace("<//>", "//");

    output = output.replace("httpx", "https");

    Ok(output)
}
