#ifndef VQ_H
#define VQ_H
#include <stddef.h>
#include <stdint.h>
/* Borrowed immutable packed weights must outlive model and every session. */
typedef struct vq_model vq_model;
typedef struct vq_session vq_session;
vq_model *vq_open(const void *data, size_t bytes);
void vq_close(vq_model *m);
uint32_t vq_vocab(const vq_model *m);
uint32_t vq_layers(const vq_model *m);
vq_session *vq_session_new(const vq_model *m,uint32_t context);
void vq_session_free(vq_session *s);
int vq_begin(vq_session *s,uint32_t token);
int vq_begin_ex(vq_session *s,uint32_t token,int want_logits);
/* Execute bounded projection rows or a single non-projection phase.
   0=more work, 1=token committed and logits ready, -1=invalid/fault. */
int vq_step(vq_session *s,uint32_t rows);
uint32_t vq_position(const vq_session *s);
uint32_t vq_layer(const vq_session *s);
uint32_t vq_phase(const vq_session *s);
const float *vq_logits(const vq_session *s);
#endif
