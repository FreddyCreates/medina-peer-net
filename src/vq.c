#include "vq.h"
#include <math.h>
#include <stdlib.h>
#include <string.h>
#include <limits.h>
#include <float.h>
#ifdef VQ_AVX2
#include <immintrin.h>
#endif

typedef struct {const unsigned char *p; uint32_t r,c; size_t stride;} mat;
typedef struct {const unsigned char *in,*post,*qn,*kn; mat q,k,v,o,g,u,d;} layer;
struct vq_model {uint32_t d,ff,h,kv,hd,n,v,ctx,bits,tied; float eps,theta; mat emb,head; const unsigned char *norm; layer *l;};
struct vq_session {const vq_model *m; uint32_t cap,pos,layer,phase,row; int bad,ready,want_logits; float *x,*z,*q,*k,*v,*att,*tmp,*g,*u,*logits,*kc,*vc,*score,*cosine,*sine;};
enum {IDLE, NORM,Q,K,V,ROT,ATT,O,POST,GATE,UP,ACT,DOWN,ADD,FINAL,HEAD};
static uint32_t u32(const unsigned char *p){return (uint32_t)p[0]|(uint32_t)p[1]<<8|(uint32_t)p[2]<<16|(uint32_t)p[3]<<24;}
static float f32(const unsigned char *p){uint32_t u=u32(p);float f;memcpy(&f,&u,4);return f;}
static int take(const unsigned char **p,size_t *left,size_t n,const unsigned char **out){if(n>*left)return 0;*out=*p;*p+=n;*left-=n;return 1;}
static int matrix(const unsigned char **p,size_t *left,mat *a,uint32_t r,uint32_t c,uint32_t bits){
 size_t stride=((size_t)c+31)/32*(bits==8?36:20);if(!r||stride>SIZE_MAX/r)return 0;
 a->r=r;a->c=c;a->stride=stride;return take(p,left,stride*r,&a->p);
}
vq_model *vq_open(const void *data,size_t bytes){
 if(!data||bytes<56||sizeof(float)!=4||FLT_RADIX!=2||memcmp(data,"VQW3\1\0\0\0",8))return NULL;
 const unsigned char *p=data;vq_model *m=calloc(1,sizeof *m);if(!m)return NULL;
 m->d=u32(p+8);m->ff=u32(p+12);m->h=u32(p+16);m->kv=u32(p+20);m->hd=u32(p+24);m->n=u32(p+28);m->v=u32(p+32);m->ctx=u32(p+36);m->bits=u32(p+40);m->tied=u32(p+44);m->eps=f32(p+48);m->theta=f32(p+52);
 if(!m->d||m->d>16384||!m->ff||m->ff>65536||!m->h||m->h>128||!m->kv||m->kv>m->h||m->h%m->kv||!m->hd||m->hd>512||m->hd%2||!m->n||m->n>128||!m->v||m->v>262144||!m->ctx||m->ctx>1048576||(m->bits!=4&&m->bits!=8)||m->tied>1||!isfinite(m->eps)||m->eps<=0||!isfinite(m->theta)||m->theta<=1)goto fail;
 p+=56;bytes-=56;m->l=calloc(m->n,sizeof(layer));if(!m->l)goto fail;
 #define MAT(a,r,c) if(!matrix(&p,&bytes,&(a),(r),(c),m->bits))goto fail
 #define VEC(a,c) if(!take(&p,&bytes,(size_t)(c)*4,&(a)))goto fail
 MAT(m->emb,m->v,m->d);
 for(uint32_t i=0;i<m->n;i++){layer *l=m->l+i;uint32_t q=m->h*m->hd,k=m->kv*m->hd;
 VEC(l->in,m->d);VEC(l->post,m->d);VEC(l->qn,m->hd);VEC(l->kn,m->hd);
 MAT(l->q,q,m->d);MAT(l->k,k,m->d);MAT(l->v,k,m->d);MAT(l->o,m->d,q);
 MAT(l->g,m->ff,m->d);MAT(l->u,m->ff,m->d);MAT(l->d,m->d,m->ff);}
 VEC(m->norm,m->d);if(m->tied)m->head=m->emb;else{MAT(m->head,m->v,m->d);}
 if(bytes)goto fail;
 return m;
 fail:vq_close(m);return NULL;
}
void vq_close(vq_model *m){if(m){free(m->l);free(m);}}
uint32_t vq_vocab(const vq_model *m){return m?m->v:0;}
uint32_t vq_layers(const vq_model *m){return m?m->n:0;}
static float *allocf(size_t n){return n<=SIZE_MAX/sizeof(float)?calloc(n,sizeof(float)):NULL;}
vq_session *vq_session_new(const vq_model *m,uint32_t cap){
 if(!m||!cap||cap>m->ctx||cap>32768)return NULL;
 size_t cache=(size_t)m->n*m->kv*m->hd;if(cache>SIZE_MAX/cap)return NULL;cache*=cap;
 /* 4 GiB combined KV cap, including both caches. */
 if(cache>536870912u)return NULL;
 vq_session *s=calloc(1,sizeof *s);if(!s)return NULL;s->m=m;s->cap=cap;
 #define ALLOC(a,n) if(!(s->a=allocf(n)))goto fail
 ALLOC(x,m->d);ALLOC(z,m->d);ALLOC(q,m->h*m->hd);ALLOC(k,m->kv*m->hd);ALLOC(v,m->kv*m->hd);ALLOC(att,m->h*m->hd);ALLOC(tmp,m->d);ALLOC(g,m->ff);ALLOC(u,m->ff);ALLOC(logits,m->v);ALLOC(kc,cache);ALLOC(vc,cache);ALLOC(score,cap);ALLOC(cosine,m->hd/2);ALLOC(sine,m->hd/2);
 return s;
 fail:vq_session_free(s);return NULL;
}
void vq_session_free(vq_session *s){if(!s)return;
 free(s->x);free(s->z);free(s->q);free(s->k);free(s->v);free(s->att);free(s->tmp);free(s->g);free(s->u);free(s->logits);free(s->kc);free(s->vc);free(s->score);free(s->cosine);free(s->sine);free(s);}
static int val(const unsigned char *p,uint32_t i,uint32_t bits){return bits==8?(p[i]<128?(int)p[i]:(int)p[i]-256):((p[i/2]>>((i%2)*4))&15)-8;}
static void decode(const mat *a,uint32_t row,uint32_t bits,float *out){
 const unsigned char *p=a->p+row*a->stride;uint32_t block=bits==8?36:20;
 for(uint32_t j=0;j<a->c;j+=32,p+=block){float scale=f32(p);for(uint32_t k=0;k<32&&j+k<a->c;k++)out[j+k]=scale*val(p+4,k,bits);}
}
/* Independent lanes permit vectorization while preserving a fixed reduction order. */
static float dot(const mat *a,uint32_t row,uint32_t bits,const float *in){
 const unsigned char *p=a->p+row*a->stride;uint32_t block=bits==8?36:20;float sum=0;
 for(uint32_t j=0;j<a->c;j+=32,p+=block){
  float lanes[8]={0};uint32_t width=a->c-j<32?a->c-j:32;const unsigned char *q=p+4;
#ifdef VQ_AVX2
  if(width==32){
   __m256 acc=_mm256_setzero_ps();
   __m128i lo,hi;
   if(bits==8){lo=_mm_loadu_si128((const __m128i *)(const void *)q);hi=_mm_loadu_si128((const __m128i *)(const void *)(q+16));}
   else{
    __m128i bytes=_mm_loadu_si128((const __m128i *)(const void *)q), mask=_mm_set1_epi8(15), bias=_mm_set1_epi8(8);
    __m128i a=_mm_sub_epi8(_mm_and_si128(bytes,mask),bias);
    __m128i b=_mm_sub_epi8(_mm_and_si128(_mm_srli_epi16(bytes,4),mask),bias);
    lo=_mm_unpacklo_epi8(a,b);hi=_mm_unpackhi_epi8(a,b);
   }
   __m128i chunks[4]={lo,_mm_srli_si128(lo,8),hi,_mm_srli_si128(hi,8)};
   for(uint32_t k=0;k<4;k++){
    __m256 weights=_mm256_cvtepi32_ps(_mm256_cvtepi8_epi32(chunks[k]));
    acc=_mm256_add_ps(acc,_mm256_mul_ps(weights,_mm256_loadu_ps(in+j+8*k)));
   }
   _mm256_storeu_ps(lanes,acc);
  }else
#endif
  if(bits==8){for(uint32_t k=0;k<width;k++)lanes[k%8]+=(float)(q[k]<128?(int)q[k]:(int)q[k]-256)*in[j+k];}
  else{for(uint32_t k=0;k<width;k++)lanes[k%8]+=(float)(((q[k/2]>>((k%2)*4))&15)-8)*in[j+k];}
  float z=((lanes[0]+lanes[1])+(lanes[2]+lanes[3]))+((lanes[4]+lanes[5])+(lanes[6]+lanes[7]));sum+=f32(p)*z;
 }return sum;
}
static void rms(float *out,const float *in,const unsigned char *w,uint32_t n,float e){
 float sum=0;for(uint32_t i=0;i<n;i++)sum+=in[i]*in[i];float inv=1.0f/sqrtf(sum/n+e);
 for(uint32_t i=0;i<n;i++)out[i]=in[i]*inv*f32(w+(size_t)i*4);
}
static void rope(vq_session *s,float *x,const unsigned char *w,uint32_t heads){
 uint32_t d=s->m->hd;for(uint32_t h=0;h<heads;h++){float *p=x+(size_t)h*d;rms(p,p,w,d,s->m->eps);
 for(uint32_t i=0;i<d/2;i++){float a=p[i],b=p[i+d/2];p[i]=a*s->cosine[i]-b*s->sine[i];p[i+d/2]=b*s->cosine[i]+a*s->sine[i];}}
}
int vq_begin_ex(vq_session *s,uint32_t token,int want_logits){
 if(!s||s->bad||s->phase!=IDLE||s->pos>=s->cap||token>=s->m->v)return -1;
 s->ready=0;s->want_logits=!!want_logits;s->layer=0;s->row=0;s->phase=NORM;
 decode(&s->m->emb,token,s->m->bits,s->x);
 for(uint32_t i=0;i<s->m->hd/2;i++){float angle=s->pos*powf(s->m->theta,-2.f*i/s->m->hd);s->cosine[i]=cosf(angle);s->sine[i]=sinf(angle);}return 0;
}
int vq_begin(vq_session *s,uint32_t token){return vq_begin_ex(s,token,1);}
static void next(vq_session *s,uint32_t p){s->phase=p;s->row=0;}
static int project(vq_session *s,const mat *a,const float *in,float *out,uint32_t budget,uint32_t p){
 uint32_t end=s->row+budget;if(end>a->r)end=a->r;
 for(;s->row<end;s->row++){float f=dot(a,s->row,s->m->bits,in);if(!isfinite(f)){s->bad=1;return -1;}out[s->row]=f;}
 if(s->row==a->r)next(s,p);
 return 0;
}
static int attention(vq_session *s){
 const vq_model *m=s->m;uint32_t h=s->row,hd=m->hd,kv=m->kv*hd,kh=h/(m->h/m->kv);
 size_t base=(size_t)s->layer*s->cap*kv+(size_t)kh*hd;
 const float *q=s->q+(size_t)h*hd;float *out=s->att+(size_t)h*hd;
 float mx=-INFINITY;for(uint32_t t=0;t<=s->pos;t++){const float *k=s->kc+base+(size_t)t*kv;float d=0;for(uint32_t i=0;i<hd;i++)d+=q[i]*k[i];d/=sqrtf(hd);if(!isfinite(d))return -1;s->score[t]=d;if(d>mx)mx=d;}
 float total=0;for(uint32_t t=0;t<=s->pos;t++){s->score[t]=expf(s->score[t]-mx);total+=s->score[t];}
 for(uint32_t i=0;i<hd;i++){float z=0;for(uint32_t t=0;t<=s->pos;t++)z+=(s->score[t]/total)*s->vc[base+(size_t)t*kv+i];out[i]=z;if(!isfinite(z))return -1;}
 if(++s->row==m->h)next(s,O);
 return 0;
}
int vq_step(vq_session *s,uint32_t rows){
 if(!s||s->bad||s->phase==IDLE||!rows||rows>256)return -1;
 const vq_model *m=s->m;const layer *l=m->l+s->layer;size_t kv=(size_t)m->kv*m->hd;
 switch(s->phase){
 case NORM:rms(s->z,s->x,l->in,m->d,m->eps);next(s,Q);break;
 case Q:return project(s,&l->q,s->z,s->q,rows,K);
 case K:return project(s,&l->k,s->z,s->k,rows,V);
 case V:return project(s,&l->v,s->z,s->v,rows,ROT);
 case ROT:{rope(s,s->q,l->qn,m->h);rope(s,s->k,l->kn,m->kv);size_t offset=((size_t)s->layer*s->cap+s->pos)*kv;
 memcpy(s->kc+offset,s->k,kv*4);memcpy(s->vc+offset,s->v,kv*4);next(s,ATT);break;}
 case ATT:if(attention(s)<0){s->bad=1;return -1;}break;
 case O:return project(s,&l->o,s->att,s->tmp,rows,POST);
 case POST:for(uint32_t i=0;i<m->d;i++)s->x[i]+=s->tmp[i];rms(s->z,s->x,l->post,m->d,m->eps);next(s,GATE);break;
 case GATE:return project(s,&l->g,s->z,s->g,rows,UP);
 case UP:return project(s,&l->u,s->z,s->u,rows,ACT);
 case ACT:for(uint32_t i=0;i<m->ff;i++){float a=s->g[i];s->g[i]=(a/(1.f+expf(-a)))*s->u[i];}next(s,DOWN);break;
 case DOWN:return project(s,&l->d,s->g,s->tmp,rows,ADD);
 case ADD:for(uint32_t i=0;i<m->d;i++)s->x[i]+=s->tmp[i];if(s->layer+1<m->n){s->layer++;next(s,NORM);}else if(s->want_logits)next(s,FINAL);else{s->pos++;next(s,IDLE);return 1;}break;
 case FINAL:rms(s->z,s->x,m->norm,m->d,m->eps);next(s,HEAD);break;
 case HEAD:if(project(s,&m->head,s->z,s->logits,rows,IDLE)<0)return -1;if(s->phase==IDLE){s->pos++;s->ready=1;return 1;}break;
 default:s->bad=1;return -1;
 }return 0;
}
uint32_t vq_position(const vq_session *s){return s?s->pos:0;}
uint32_t vq_layer(const vq_session *s){return s?s->layer:0;}
uint32_t vq_phase(const vq_session *s){return s?s->phase:0;}
const float *vq_logits(const vq_session *s){return s&&s->ready?s->logits:NULL;}
