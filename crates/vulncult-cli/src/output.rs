use crate::commands::OutputFormat;

pub trait OutputFormatter {
    fn format(&self, format: OutputFormat) -> String;
}
