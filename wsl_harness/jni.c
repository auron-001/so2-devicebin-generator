// Stateful fake JNI with real APK signing cert for app-hash. Auto-generated.
#include <stdio.h>
#include <stdint.h>
#include <string.h>
#include <stdlib.h>
#include "cert_der.h"
#include "keystore_cert.h"

enum { K_GEN=0,K_STR,K_CLASS,K_MID,K_FID,K_BARR,K_OARR };
typedef struct FObj{ int kind; char sig[160]; char name[96]; char* str; const unsigned char* data; int len; } FObj;
static FObj* mk(int k){ FObj*o=calloc(1,sizeof(FObj)); o->kind=k; return o; }
static FObj* mkstr(const char*s){ FObj*o=mk(K_STR); o->str=strdup(s?s:""); return o; }
static FObj* mkbarr(const unsigned char*d,int n){ FObj*o=mk(K_BARR); o->data=d; o->len=n; return o; }
static const char* SAFE(const char*s){ static char b[160]; if(!s||(uintptr_t)s<0x1000)return ""; int i=0;for(;i<159;i++){char c=s[i];if(!c)break;if(c<9||c>126){b[i]=0;return b;}b[i]=c;}b[i]=0;return b; }
static const char* ret_of(const char*s){ const char*p=strrchr(s,')'); return p?p+1:s; }

// android_id (= выбранный device_id). Читается из /root/cap/gen_androidid (генератор меняет на каждый бин).
static char g_androidid[80]="";
static const char* androidid(void){
  if(!g_androidid[0]){
    FILE*f=fopen("/root/cap/gen_androidid","r");
    if(f){ if(fgets(g_androidid,79,f)){} fclose(f);
      int n=(int)strlen(g_androidid);
      while(n>0 && (g_androidid[n-1]=='\n'||g_androidid[n-1]=='\r'||g_androidid[n-1]==' '||g_androidid[n-1]=='\t')) g_androidid[--n]=0; }
    if(!g_androidid[0]) strcpy(g_androidid,"fa653ac734775ee7");
  }
  return g_androidid;
}
// Пути установки приложения (sourceDir/codePath/libDir) — правдоподобные.
#define APK_BASE "/data/app/~~aBcDeFgH==/com.axlebolt.standoff2-iJkLmNoP==/base.apk"
#define APK_LIB  "/data/app/~~aBcDeFgH==/com.axlebolt.standoff2-iJkLmNoP==/lib/arm64"

static void* f_FindClass(void*e,const char*n){ fprintf(stderr,"[JNIQ] FindClass %s\n",SAFE(n)); FObj*o=mk(K_CLASS); strncpy(o->name,SAFE(n),95); return o; }
static void* f_GetMethodID(void*e,void*c,const char*n,const char*s){ FObj*o=mk(K_MID); strncpy(o->sig,SAFE(s),159); strncpy(o->name,SAFE(n),95); fprintf(stderr,"[JNIQ] MID name=%s sig=%s\n",o->name,o->sig); return o; }
static void* f_GetFieldID(void*e,void*c,const char*n,const char*s){ FObj*o=mk(K_FID); strncpy(o->sig,SAFE(s),159); strncpy(o->name,SAFE(n),95); fprintf(stderr,"[JNIQ] FID name=%s sig=%s\n",o->name,o->sig); return o; }
static void* ret_by_type(const char*r){
  if(!strcmp(r,"[B")) return mkbarr(SIGN_CERT,SIGN_CERT_LEN);          // toByteArray() -> cert
  if(r[0]=='[' && strstr(r,"Signature")){ FObj*o=mk(K_OARR); o->len=1; return o; } // signatures[]
  if(r[0]=='L' && strstr(r,"String")) return mkstr("com.axlebolt.standoff2");
  return mk(K_GEN);
}
static void* f_CallObj(void*e,void*o,void*mid,void*a){
  FObj*m=(FObj*)mid; const char* nm=(m&&m->kind==K_MID)?m->name:"";
  if(!strcmp(nm,"getString"))                return mkstr(androidid());            // Settings.Secure android_id
  if(!strcmp(nm,"getInstallerPackageName"))  return mkstr("com.android.vending");
  if(!strcmp(nm,"getPackageName"))           return mkstr("com.axlebolt.standoff2");
  if(!strcmp(nm,"getPackageCodePath"))       return mkstr(APK_BASE);
  if(!strcmp(nm,"vmInstructionSet"))         return mkstr("arm64");
  if(!strcmp(nm,"getCertificateChain")){ FObj*o=mk(K_OARR); o->len=1; return o; } // keystore chain [1]
  if(!strcmp(nm,"getEncoded"))               return mkbarr(KS_CERT,KS_CERT_LEN);   // Certificate.getEncoded -> keystore cert DER
  return ret_by_type((m&&m->kind==K_MID)?ret_of(m->sig):"L");
}
static void* f_GetObjField(void*e,void*o,void*fid){
  FObj*f=(FObj*)fid; const char* nm=(f&&f->kind==K_FID)?f->name:"";
  if(!strcmp(nm,"sourceDir")||!strcmp(nm,"publicSourceDir")) return mkstr(APK_BASE);
  if(!strcmp(nm,"nativeLibraryDir"))                         return mkstr(APK_LIB);
  return ret_by_type((f&&f->kind==K_FID)?f->sig:"L");
}
static const char* f_GetStrUTF(void*e,void*s,void*ic){ if(ic)*(unsigned char*)ic=0; FObj*o=(FObj*)s; return (o&&o->kind==K_STR&&o->str)?o->str:""; }
static int f_GetStrUTFLen(void*e,void*s){ FObj*o=(FObj*)s; return (o&&o->kind==K_STR&&o->str)?(int)strlen(o->str):0; }
static void* f_NewStrUTF(void*e,const char*c){ return mkstr(SAFE(c)); }
static int f_GetArrLen(void*e,void*a){ FObj*o=(FObj*)a; if(!o)return 0; if(o->kind==K_BARR)return o->len; if(o->kind==K_OARR)return o->len; return 0; }
static void* f_GetObjArrEl(void*e,void*a,int i){ return mk(K_GEN); }  // Signature element
static void* f_GetByteArrElems(void*e,void*a,void*ic){ FObj*o=(FObj*)a; if(ic)*(unsigned char*)ic=0; return (o&&o->kind==K_BARR)?(void*)o->data:(void*)""; }
static void f_GetByteArrRegion(void*e,void*a,int st,int ln,void*buf){ FObj*o=(FObj*)a; if(o&&o->kind==K_BARR&&st>=0&&st+ln<=o->len) memcpy(buf,o->data+st,ln); }
static long f_zero(){ return 0; }
static void* f_gen(){ return mk(K_GEN); }
static int f_RegisterNatives(void*e,void*c,void*m,int n){ return 0; }
static long f_PushLocalFrame(void*e,int n){ return 0; }
static void* f_PopLocalFrame(void*e,void*r){ return r?r:mk(K_GEN); }
static int f_GetVersion(void*e){ return 0x00010006; }

void* JNIENV_ITF[256];
void* g_envptr = JNIENV_ITF;
__attribute__((constructor)) static void jni_init(void){
  for(int i=0;i<256;i++) JNIENV_ITF[i]=(void*)f_gen;
  JNIENV_ITF[37]=(void*)f_zero;
  JNIENV_ITF[38]=(void*)f_zero;
  JNIENV_ITF[39]=(void*)f_zero;
  JNIENV_ITF[40]=(void*)f_zero;
  JNIENV_ITF[41]=(void*)f_zero;
  JNIENV_ITF[42]=(void*)f_zero;
  JNIENV_ITF[43]=(void*)f_zero;
  JNIENV_ITF[44]=(void*)f_zero;
  JNIENV_ITF[45]=(void*)f_zero;
  JNIENV_ITF[46]=(void*)f_zero;
  JNIENV_ITF[47]=(void*)f_zero;
  JNIENV_ITF[48]=(void*)f_zero;
  JNIENV_ITF[49]=(void*)f_zero;
  JNIENV_ITF[50]=(void*)f_zero;
  JNIENV_ITF[51]=(void*)f_zero;
  JNIENV_ITF[52]=(void*)f_zero;
  JNIENV_ITF[53]=(void*)f_zero;
  JNIENV_ITF[54]=(void*)f_zero;
  JNIENV_ITF[55]=(void*)f_zero;
  JNIENV_ITF[56]=(void*)f_zero;
  JNIENV_ITF[57]=(void*)f_zero;
  JNIENV_ITF[58]=(void*)f_zero;
  JNIENV_ITF[59]=(void*)f_zero;
  JNIENV_ITF[60]=(void*)f_zero;
  JNIENV_ITF[61]=(void*)f_zero;
  JNIENV_ITF[62]=(void*)f_zero;
  JNIENV_ITF[63]=(void*)f_zero;
  JNIENV_ITF[67]=(void*)f_zero;
  JNIENV_ITF[68]=(void*)f_zero;
  JNIENV_ITF[69]=(void*)f_zero;
  JNIENV_ITF[70]=(void*)f_zero;
  JNIENV_ITF[71]=(void*)f_zero;
  JNIENV_ITF[72]=(void*)f_zero;
  JNIENV_ITF[73]=(void*)f_zero;
  JNIENV_ITF[74]=(void*)f_zero;
  JNIENV_ITF[75]=(void*)f_zero;
  JNIENV_ITF[76]=(void*)f_zero;
  JNIENV_ITF[77]=(void*)f_zero;
  JNIENV_ITF[78]=(void*)f_zero;
  JNIENV_ITF[79]=(void*)f_zero;
  JNIENV_ITF[80]=(void*)f_zero;
  JNIENV_ITF[81]=(void*)f_zero;
  JNIENV_ITF[82]=(void*)f_zero;
  JNIENV_ITF[83]=(void*)f_zero;
  JNIENV_ITF[84]=(void*)f_zero;
  JNIENV_ITF[85]=(void*)f_zero;
  JNIENV_ITF[86]=(void*)f_zero;
  JNIENV_ITF[87]=(void*)f_zero;
  JNIENV_ITF[88]=(void*)f_zero;
  JNIENV_ITF[89]=(void*)f_zero;
  JNIENV_ITF[90]=(void*)f_zero;
  JNIENV_ITF[91]=(void*)f_zero;
  JNIENV_ITF[92]=(void*)f_zero;
  JNIENV_ITF[93]=(void*)f_zero;
  JNIENV_ITF[96]=(void*)f_zero;
  JNIENV_ITF[97]=(void*)f_zero;
  JNIENV_ITF[98]=(void*)f_zero;
  JNIENV_ITF[99]=(void*)f_zero;
  JNIENV_ITF[100]=(void*)f_zero;
  JNIENV_ITF[101]=(void*)f_zero;
  JNIENV_ITF[102]=(void*)f_zero;
  JNIENV_ITF[103]=(void*)f_zero;
  JNIENV_ITF[117]=(void*)f_zero;
  JNIENV_ITF[118]=(void*)f_zero;
  JNIENV_ITF[119]=(void*)f_zero;
  JNIENV_ITF[120]=(void*)f_zero;
  JNIENV_ITF[121]=(void*)f_zero;
  JNIENV_ITF[122]=(void*)f_zero;
  JNIENV_ITF[123]=(void*)f_zero;
  JNIENV_ITF[124]=(void*)f_zero;
  JNIENV_ITF[125]=(void*)f_zero;
  JNIENV_ITF[126]=(void*)f_zero;
  JNIENV_ITF[127]=(void*)f_zero;
  JNIENV_ITF[128]=(void*)f_zero;
  JNIENV_ITF[129]=(void*)f_zero;
  JNIENV_ITF[130]=(void*)f_zero;
  JNIENV_ITF[131]=(void*)f_zero;
  JNIENV_ITF[132]=(void*)f_zero;
  JNIENV_ITF[133]=(void*)f_zero;
  JNIENV_ITF[134]=(void*)f_zero;
  JNIENV_ITF[135]=(void*)f_zero;
  JNIENV_ITF[136]=(void*)f_zero;
  JNIENV_ITF[137]=(void*)f_zero;
  JNIENV_ITF[138]=(void*)f_zero;
  JNIENV_ITF[139]=(void*)f_zero;
  JNIENV_ITF[140]=(void*)f_zero;
  JNIENV_ITF[141]=(void*)f_zero;
  JNIENV_ITF[142]=(void*)f_zero;
  JNIENV_ITF[143]=(void*)f_zero;
  JNIENV_ITF[146]=(void*)f_zero;
  JNIENV_ITF[147]=(void*)f_zero;
  JNIENV_ITF[148]=(void*)f_zero;
  JNIENV_ITF[149]=(void*)f_zero;
  JNIENV_ITF[150]=(void*)f_zero;
  JNIENV_ITF[151]=(void*)f_zero;
  JNIENV_ITF[152]=(void*)f_zero;
  JNIENV_ITF[153]=(void*)f_zero;
  JNIENV_ITF[4]=(void*)f_GetVersion; // GetVersion
  JNIENV_ITF[6]=(void*)f_FindClass; // FindClass
  JNIENV_ITF[15]=(void*)f_zero; // ExceptionOccurred
  JNIENV_ITF[17]=(void*)f_zero; // ExceptionClear
  JNIENV_ITF[228]=(void*)f_zero; // ExceptionCheck
  JNIENV_ITF[19]=(void*)f_PushLocalFrame; // PushLocalFrame
  JNIENV_ITF[20]=(void*)f_PopLocalFrame; // PopLocalFrame
  JNIENV_ITF[23]=(void*)f_zero; // DeleteLocalRef
  JNIENV_ITF[33]=(void*)f_GetMethodID; // GetMethodID
  JNIENV_ITF[113]=(void*)f_GetMethodID; // GetStaticMethodID
  JNIENV_ITF[34]=(void*)f_CallObj; // CallObjectMethod
  JNIENV_ITF[35]=(void*)f_CallObj; // CallObjectMethodV
  JNIENV_ITF[36]=(void*)f_CallObj; // CallObjectMethodA
  JNIENV_ITF[64]=(void*)f_CallObj; // CallNonvirtualObjectMethod
  JNIENV_ITF[65]=(void*)f_CallObj; // CallNonvirtualObjectMethodV
  JNIENV_ITF[66]=(void*)f_CallObj; // CallNonvirtualObjectMethodA
  JNIENV_ITF[114]=(void*)f_CallObj; // CallStaticObjectMethod
  JNIENV_ITF[115]=(void*)f_CallObj; // CallStaticObjectMethodV
  JNIENV_ITF[116]=(void*)f_CallObj; // CallStaticObjectMethodA
  JNIENV_ITF[94]=(void*)f_GetFieldID; // GetFieldID
  JNIENV_ITF[144]=(void*)f_GetFieldID; // GetStaticFieldID
  JNIENV_ITF[95]=(void*)f_GetObjField; // GetObjectField
  JNIENV_ITF[145]=(void*)f_GetObjField; // GetStaticObjectField
  JNIENV_ITF[167]=(void*)f_NewStrUTF; // NewStringUTF
  JNIENV_ITF[168]=(void*)f_GetStrUTFLen; // GetStringUTFLength
  JNIENV_ITF[169]=(void*)f_GetStrUTF; // GetStringUTFChars
  JNIENV_ITF[170]=(void*)f_zero; // ReleaseStringUTFChars
  JNIENV_ITF[171]=(void*)f_GetArrLen; // GetArrayLength
  JNIENV_ITF[173]=(void*)f_GetObjArrEl; // GetObjectArrayElement
  JNIENV_ITF[184]=(void*)f_GetByteArrElems; // GetByteArrayElements
  JNIENV_ITF[192]=(void*)f_zero; // ReleaseByteArrayElements
  JNIENV_ITF[200]=(void*)f_GetByteArrRegion; // GetByteArrayRegion
  JNIENV_ITF[215]=(void*)f_RegisterNatives; // RegisterNatives
  JNIENV_ITF[217]=(void*)f_zero; // MonitorEnter
  JNIENV_ITF[218]=(void*)f_zero; // MonitorExit
}

static long vm_Destroy(void*v){return 0;}
static long vm_Attach(void*v,void**pe,void*a){ *pe=&g_envptr; return 0; }
static long vm_Detach(void*v){return 0;}
static long vm_GetEnv(void*v,void**pe,int x){ *pe=&g_envptr; return 0; }
void* JAVAVM_ITF[8]={0,0,0,(void*)vm_Destroy,(void*)vm_Attach,(void*)vm_Detach,(void*)vm_GetEnv,(void*)vm_Attach};
void* g_vmptr=JAVAVM_ITF;
void* jni_get_javavm(void){ return &g_vmptr; }
int jni_seen_count(void){ return 0; }
