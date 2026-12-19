#ifndef LABWC_CALENDAR_DAV_XML_H
#define LABWC_CALENDAR_DAV_XML_H
#include <stddef.h>
struct lc_xml_event {
    int kind; /* 1=start, 2=end, 3=text */
    int depth, empty;
    const char *name, *ns, *text;
    size_t text_len;
};
void *lc_xml_open(const char *raw, size_t length);
void lc_xml_close(void *reader);
int lc_xml_next(void *reader, struct lc_xml_event *event);
int lc_xml_component_name(void *reader, char *out, size_t cap);
#endif
