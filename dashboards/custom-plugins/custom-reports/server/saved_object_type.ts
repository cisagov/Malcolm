// The saved-object type name for report templates.
//
// Shared by the type registration and the template routes so the two cannot
// disagree about what they are reading and writing.
//
// NOTE: the string is deliberately still `smart_report_template` even though
// the plugin was renamed to custom-reports. It is the on-disk type of every
// template already stored in a .kibana index; changing it would orphan them
// and require a migration for no functional gain.
export const SAVED_OBJECT_TYPE = 'smart_report_template';
