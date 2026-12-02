// Still smart_report_template, not custom_report_template: this is the on-disk
// type of every template already stored in a .kibana index, so renaming it
// orphans them and needs a migration.
export const SAVED_OBJECT_TYPE = 'smart_report_template';
