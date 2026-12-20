#ifndef LAB_STATS_H
#define LAB_STATS_H
#include <stdint.h>
struct lab_counts {
    uint64_t attempts, reject_z, reject_lowbits, reject_ct0, reject_hint;
};
extern struct lab_counts lab_stats;
#endif
