// Route 2 harness: грузим libunity.so (AArch64 Android .so) своим мини-загрузчиком
// в glibc-aarch64 процессе под qemu-aarch64, импорты роутим в glibc/стабы,
// затем зовём env-gateway 0xbf02240(payload, nonce) и печатаем результат.
#define _GNU_SOURCE
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <stdint.h>
#include <fcntl.h>
#include <unistd.h>
#include <dlfcn.h>
#include <elf.h>
#include <sys/mman.h>
#include <signal.h>
#include <ucontext.h>
#include <setjmp.h>

static sigjmp_buf g_jb;
static volatile int g_in_init=0;

// захват реального arg/nonce на входе воркера через BRK
static char g_cap_arg[65536]; static char g_cap_nonce[1024];
static volatile int g_cap_done=0;
static unsigned int g_gate_orig=0; static unsigned long g_gate_addr=0;

#define GATEWAY 0xbf02240UL
static uint8_t *BASE;

// ---- стаб и оверрайды импортов ----
static long generic_stub(void){ return 0; }
static uint64_t g_guard = 0x1122334455667788ULL;

// Профиль девайса варьируется per-bin: читается из /root/cap/gen_profile (key=value),
// иначе дефолт SM-S908E. Запись прямо в value (gather многопоточный — без общих static).
static char g_prof[8192]; static int g_prof_loaded=0;
static void prof_load(void){
    if(g_prof_loaded) return; g_prof_loaded=1; g_prof[0]=0;
    FILE*f=fopen("/root/cap/gen_profile","rb");
    if(f){ size_t n=fread(g_prof,1,sizeof(g_prof)-1,f); g_prof[n]=0; fclose(f); }
}
static int my___system_property_get(const char*name, char*value){
    prof_load();
    if(g_prof[0]){
        size_t nl=strlen(name); char*p=g_prof;
        while(*p){
            if(!strncmp(p,name,nl) && p[nl]=='='){
                char*s=p+nl+1; int i=0;
                while(s[i] && s[i]!='\n' && s[i]!='\r' && i<91){ value[i]=s[i]; i++; }
                value[i]=0; return i;
            }
            char*eol=strchr(p,'\n'); if(!eol) break; p=eol+1;
        }
    }
    const char* v = NULL;
    if(!strcmp(name,"ro.build.version.sdk")) v="28";
    else if(!strcmp(name,"ro.build.version.release")) v="9";
    else if(!strcmp(name,"ro.build.version.incremental")) v="S908EXXS2BWA2";
    else if(!strcmp(name,"ro.build.id")) v="TP1A.220624.014";
    else if(!strcmp(name,"ro.build.display.id")) v="TP1A.220624.014";
    else if(!strcmp(name,"ro.build.type")) v="user";
    else if(!strcmp(name,"ro.build.tags")) v="release-keys";
    else if(!strcmp(name,"ro.build.flavor")) v="b0qxxx-user";
    else if(!strcmp(name,"ro.build.host")) v="SWDK6319";
    else if(!strcmp(name,"ro.build.user")) v="dpi";
    else if(!strcmp(name,"ro.product.model")) v="SM-S908E";
    else if(!strcmp(name,"ro.product.name")) v="b0qxxx";
    else if(!strcmp(name,"ro.product.brand")) v="samsung";
    else if(!strcmp(name,"ro.product.manufacturer")) v="samsung";
    else if(!strcmp(name,"ro.product.device")) v="b0q";
    else if(!strcmp(name,"ro.product.board")) v="taro";
    else if(!strcmp(name,"ro.product.cpu.abi")) v="arm64-v8a";
    else if(!strcmp(name,"ro.product.cpu.abilist")) v="arm64-v8a,armeabi-v7a,armeabi";
    else if(!strcmp(name,"ro.hardware")) v="qcom";
    else if(!strcmp(name,"ro.board.platform")) v="taro";
    else if(!strcmp(name,"ro.bootloader")) v="S908EXXS2BWA2";
    else if(!strcmp(name,"ro.build.fingerprint")) v="samsung/b0qxxx/b0q:9/TP1A.220624.014/S908EXXS2BWA2:user/release-keys";
    else if(!strcmp(name,"ro.build.description")) v="b0qxxx-user 9 TP1A.220624.014 S908EXXS2BWA2 release-keys";
    else if(!strcmp(name,"ro.secure")) v="1";
    else if(!strcmp(name,"ro.debuggable")) v="0";
    else if(!strcmp(name,"ro.build.characteristics")) v="phone";
    else v="";
    size_t n=strlen(v); if(n>91)n=91; memcpy(value,v,n); value[n]=0; return (int)n;
}
static unsigned my_arc4random(void){ return 0x9E3779B9u; }
static void my_arc4random_buf(void*b,size_t n){ memset(b,0,n); }
static char g_progname_buf[]="standoff2";
static char* g_progname=g_progname_buf;

static void my_exit(int code){
  if(g_in_init) siglongjmp(g_jb,2);   // ctor вызвал exit -> пропустить
  void*ra=__builtin_return_address(0);
  fprintf(stderr,"[EXIT] exit(%d) вызван из %p (base+0x%lx)\n",
          code, ra, (unsigned long)ra-(unsigned long)BASE);
  _exit(77);
}
static void my_abort(void){
  if(g_in_init) siglongjmp(g_jb,2);
  void*ra=__builtin_return_address(0);
  fprintf(stderr,"[ABORT] abort() из %p (base+0x%lx)\n", ra, (unsigned long)ra-(unsigned long)BASE);
  _exit(78);
}
struct iovec_ { void*iov_base; size_t iov_len; };
// self-read анти-тампера: pid==свой → просто memcpy remote->local
static long my_process_vm_readv(int pid, const struct iovec_*liov, unsigned long lcnt,
                                const struct iovec_*riov, unsigned long rcnt, unsigned long fl){
  (void)pid;(void)fl; size_t total=0, ri=0, roff=0;
  for(unsigned long i=0;i<lcnt && ri<rcnt;i++){
    char*dst=liov[i].iov_base; size_t need=liov[i].iov_len, done=0;
    while(done<need && ri<rcnt){
      size_t avail=riov[ri].iov_len-roff; size_t n=need-done; if(n>avail)n=avail;
      memcpy(dst+done, (char*)riov[ri].iov_base+roff, n);
      done+=n; roff+=n; total+=n;
      if(roff>=riov[ri].iov_len){ ri++; roff=0; }
    }
  }
  return (long)total;
}
static long my_prctl(int opt, unsigned long a,unsigned long b,unsigned long c,unsigned long d){
  (void)a;(void)b;(void)c;(void)d; return 0; // PR_* -> ок
}
#include <sys/syscall.h>
extern long syscall(long,...);
static int g_svcnt=0;
static long my_syscall(long n, unsigned long a,unsigned long b,unsigned long c,
                       unsigned long d,unsigned long e,unsigned long f){
  if(n==270){ // process_vm_readv -> self memcpy
    return my_process_vm_readv((int)a,(void*)b,c,(void*)d,e,f);
  }
  if(n==271){ return 0; } // process_vm_writev -> no-op ок
  if(g_svcnt<40){ g_svcnt++; fprintf(stderr,"[syscall] nr=%ld a=0x%lx b=0x%lx\n",n,a,b); }
  return syscall(n,a,b,c,d,e,f);
}
static long my_readlink(const char*path, char*buf, unsigned long sz){
  const char* t = 0;
  if(path && strstr(path,"/proc/self/exe")) t = "/system/bin/app_process64";
  else if(path && strstr(path,"/proc/self/fd/")) t = "/dev/null";
  if(!t) return -1;
  unsigned long n = strlen(t); if(n>sz) n=sz; memcpy(buf,t,n); return (long)n;
}
// Фейковая пустая директория: любой скан (пакеты/хук-либы/proc) видит ЧИСТО.
static int g_fakedir_sentinel;
static void* my_opendir(const char*p){
  fprintf(stderr,"[opendir] %s -> fake empty\n", p?p:"(null)");
  return &g_fakedir_sentinel;
}
static void* my_readdir(void*d){ return 0; }      // пусто
static int   my_closedir(void*d){ return 0; }

struct ov { const char*name; void*fn; };
static struct ov OVER[] = {
  {"readlink",(void*)my_readlink},
  {"opendir",(void*)my_opendir},
  {"opendir64",(void*)my_opendir},
  {"fdopendir",(void*)my_opendir},
  {"readdir",(void*)my_readdir},
  {"readdir64",(void*)my_readdir},
  {"closedir",(void*)my_closedir},
  {"exit",(void*)my_exit},
  {"_exit",(void*)my_exit},
  {"_Exit",(void*)my_exit},
  {"abort",(void*)my_abort},
  {"process_vm_readv",(void*)my_process_vm_readv},
  {"prctl",(void*)my_prctl},
  {"syscall",(void*)my_syscall},
  {"arc4random",(void*)my_arc4random},
  {"arc4random_buf",(void*)my_arc4random_buf},
  {"__stack_chk_guard",(void*)&g_guard},
  {"__progname",(void*)&g_progname},
  {0,0}
};

static int g_resolved=0, g_stubbed=0;
static void* resolve(const char*name){
  for(struct ov*o=OVER;o->name;o++) if(!strcmp(o->name,name)) return o->fn;
  void* s = dlsym(RTLD_DEFAULT, name);
  if(s){ g_resolved++; return s; }
  g_stubbed++;
  return (void*)generic_stub;
}

// ---- обработчик сегфолта: печать PC и адреса ----
static int g_lowfix=0;
static void segv(int sig, siginfo_t*si, void*uc_){
  if(g_in_init) siglongjmp(g_jb,1);   // краш внутри ctor .init_array -> пропустить
  ucontext_t*uc=(ucontext_t*)uc_;
  unsigned long pc=uc->uc_mcontext.pc;
  unsigned long rel = pc - (unsigned long)BASE;
  unsigned long fa=(unsigned long)si->si_addr;
  // near-null доступ (логгер и т.п.): лениво замапить нулевую страницу и продолжить
  if(fa < 0x10000 && g_lowfix < 64){
    void*p=mmap((void*)(fa & ~0xfffUL),0x2000,PROT_READ|PROT_WRITE,
                MAP_PRIVATE|MAP_ANONYMOUS|MAP_FIXED,-1,0);
    if(p!=MAP_FAILED){ g_lowfix++;
      if(g_lowfix<=4) fprintf(stderr,"[lowfix] замапил near-null 0x%lx pc=base+0x%lx\n",fa,rel);
      return; }
  }
  fprintf(stderr,"\n[SIGSEGV] sig=%d addr=%p pc=0x%lx (base+0x%lx) lowfix=%d\n",
          sig, si->si_addr, pc, rel, g_lowfix);
  _exit(42);
}

static void trap(int sig, siginfo_t*si, void*uc_){
  ucontext_t*uc=(ucontext_t*)uc_;
  unsigned long pc=uc->uc_mcontext.pc;
  if(pc==g_gate_addr && !g_cap_done){
    char*a=(char*)uc->uc_mcontext.regs[0];
    char*b=(char*)uc->uc_mcontext.regs[1];
    int i=0; if(a){for(;i<65535&&a[i];i++)g_cap_arg[i]=a[i];} g_cap_arg[i]=0;
    i=0; if(b){for(;i<1023&&b[i];i++)g_cap_nonce[i]=b[i];} g_cap_nonce[i]=0;
    g_cap_done=1;
    *(unsigned int*)g_gate_addr=g_gate_orig;              // восстановить инструкцию
    __builtin___clear_cache((char*)g_gate_addr,(char*)g_gate_addr+4);
    return;                                                // pc не трогаем -> повтор инструкции
  }
}

int main(int argc, char**argv){
  struct sigaction sa; memset(&sa,0,sizeof sa);
  sa.sa_sigaction=segv; sa.sa_flags=SA_SIGINFO;
  sigaction(SIGSEGV,&sa,0); sigaction(SIGBUS,&sa,0); sigaction(SIGILL,&sa,0);
  struct sigaction st; memset(&st,0,sizeof st);
  st.sa_sigaction=trap; st.sa_flags=SA_SIGINFO; sigaction(SIGTRAP,&st,0);

  // под bionic подгрузим реальные libz/libm, чтобы dlsym(RTLD_DEFAULT) нашёл inflate и т.п.
  dlopen("libz.so", RTLD_GLOBAL|RTLD_NOW);
  dlopen("libm.so", RTLD_GLOBAL|RTLD_NOW);

  const char*path = argc>1?argv[1]:"/root/libunity.so";
  int fd=open(path,O_RDONLY); if(fd<0){perror("open");return 1;}
  off_t sz=lseek(fd,0,SEEK_END); lseek(fd,0,SEEK_SET);
  uint8_t*img=malloc(sz); if(read(fd,img,sz)!=sz){perror("read");return 1;} close(fd);

  Elf64_Ehdr*eh=(Elf64_Ehdr*)img;
  Elf64_Phdr*ph=(Elf64_Phdr*)(img+eh->e_phoff);
  uint64_t maxv=0, dyn_off=0, dyn_sz=0;
  for(int i=0;i<eh->e_phnum;i++){
    if(ph[i].p_type==PT_LOAD){ uint64_t e=ph[i].p_vaddr+ph[i].p_memsz; if(e>maxv)maxv=e; }
    if(ph[i].p_type==PT_DYNAMIC){ dyn_off=ph[i].p_vaddr; dyn_sz=ph[i].p_memsz; }
  }
  uint64_t span=(maxv+0xfff)&~0xfffUL;
  BASE=mmap(NULL,span,PROT_READ|PROT_WRITE,MAP_PRIVATE|MAP_ANONYMOUS,-1,0);
  if(BASE==MAP_FAILED){perror("mmap");return 1;}
  fprintf(stderr,"[load] base=%p span=0x%lx\n",BASE,span);
  { FILE*fr=fopen("/root/cap/fakerange","w");
    if(fr){ fprintf(fr,"%lx %lx\n",(unsigned long)BASE,(unsigned long)BASE+span); fclose(fr); } }
  for(int i=0;i<eh->e_phnum;i++) if(ph[i].p_type==PT_LOAD)
    memcpy(BASE+ph[i].p_vaddr, img+ph[i].p_offset, ph[i].p_filesz);

  // --- .dynamic ---
  Elf64_Dyn*dyn=(Elf64_Dyn*)(BASE+dyn_off);
  uint64_t rela=0,relasz=0,jmprel=0,pltrelsz=0,symtab=0,strtab=0,syment=24;
  uint64_t init_fn=0, init_arr=0, init_arrsz=0;
  for(Elf64_Dyn*d=dyn; d->d_tag!=DT_NULL; d++){
    switch(d->d_tag){
      case DT_RELA: rela=d->d_un.d_ptr; break;
      case DT_RELASZ: relasz=d->d_un.d_val; break;
      case DT_JMPREL: jmprel=d->d_un.d_ptr; break;
      case DT_PLTRELSZ: pltrelsz=d->d_un.d_val; break;
      case DT_SYMTAB: symtab=d->d_un.d_ptr; break;
      case DT_STRTAB: strtab=d->d_un.d_ptr; break;
      case DT_SYMENT: syment=d->d_un.d_val; break;
      case DT_INIT: init_fn=d->d_un.d_ptr; break;
      case DT_INIT_ARRAY: init_arr=d->d_un.d_ptr; break;
      case DT_INIT_ARRAYSZ: init_arrsz=d->d_un.d_val; break;
    }
  }
  Elf64_Sym*syms=(Elf64_Sym*)(BASE+symtab);
  const char*strs=(const char*)(BASE+strtab);

  #define R_TYPE(i) ((i)&0xffffffff)
  #define R_SYM(i)  ((i)>>32)
  uint64_t n_rel=0,n_glob=0,n_abs=0,n_jmp=0;
  // .rela.dyn
  Elf64_Rela*r=(Elf64_Rela*)(BASE+rela);
  for(uint64_t i=0;i<relasz/sizeof(Elf64_Rela);i++){
    uint64_t t=R_TYPE(r[i].r_info), s=R_SYM(r[i].r_info);
    uint64_t*slot=(uint64_t*)(BASE+r[i].r_offset);
    if(t==1027){ *slot=(uint64_t)BASE + r[i].r_addend; n_rel++; }
    else if(t==1025){ *slot=(uint64_t)resolve(strs+syms[s].st_name); n_glob++; }
    else if(t==257){ *slot=(uint64_t)resolve(strs+syms[s].st_name)+r[i].r_addend; n_abs++; }
  }
  // .rela.plt
  Elf64_Rela*rp=(Elf64_Rela*)(BASE+jmprel);
  for(uint64_t i=0;i<pltrelsz/sizeof(Elf64_Rela);i++){
    uint64_t s=R_SYM(rp[i].r_info);
    uint64_t*slot=(uint64_t*)(BASE+rp[i].r_offset);
    *slot=(uint64_t)resolve(strs+syms[s].st_name); n_jmp++;
  }
  fprintf(stderr,"[reloc] RELATIVE=%lu GLOB_DAT=%lu ABS64=%lu JUMP_SLOT=%lu | import resolved=%d stubbed=%d\n",
          n_rel,n_glob,n_abs,n_jmp,g_resolved,g_stubbed);

  // exec-права на LOAD с X
  for(int i=0;i<eh->e_phnum;i++) if(ph[i].p_type==PT_LOAD && (ph[i].p_flags&PF_X)){
    uint64_t a=((uint64_t)BASE+ph[i].p_vaddr)&~0xfffUL;
    uint64_t e=((uint64_t)BASE+ph[i].p_vaddr+ph[i].p_memsz+0xfff)&~0xfffUL;
    mprotect((void*)a,e-a,PROT_READ|PROT_EXEC);
  }

  // входы: payload (крупный текст) и nonce
  // WARDEN-режим: если есть /root/cap/warden_arg(+warden_nonce) — это Instance.Get(nonce,arg):
  // arg=data4-challenge, nonce=warden token (оба от сервера). Пропускаем GetFull, зовём gateway напрямую.
  int warden_mode=0;
  char*payload=malloc(0x20000); memset(payload,0,0x20000);
  char*nonce=0;
  {
    FILE*wf=fopen("/root/cap/warden_arg","rb");
    if(wf){
      size_t n=fread(payload,1,0x1ffff,wf); payload[n]=0; fclose(wf);
      static char wn[4096]; wn[0]=0;
      FILE*nf=fopen("/root/cap/warden_nonce","rb");
      if(nf){ size_t m=fread(wn,1,4095,nf); wn[m]=0; fclose(nf); }
      nonce=strdup(wn);
      warden_mode=1;
      fprintf(stderr,"[warden] mode ON: arg_len=%zu nonce_len=%zu\n",strlen(payload),strlen(nonce));
    }
  }
  if(!warden_mode){
    strcpy(payload,"{\"env\":\"test\",\"dev\":\"SM-G973F\"}");
    memset(payload+0x40,'A',0x900);              // заполнить до +0x500+
    nonce=strdup("00000000-0000-0000-0000-000000000000");
  }

  // --- прогон .init_array с пропуском падающих ctor'ов ---
  typedef void (*ctor_t)(void);
  int ok=0,skip=0;
  g_in_init=1;
  if(init_fn){
    ctor_t fn0=(ctor_t)(BASE+init_fn);
    if(sigsetjmp(g_jb,1)==0){ fn0(); ok++; } else { skip++; }
  }
  if(init_arr && init_arrsz){
    uint64_t*arr=(uint64_t*)(BASE+init_arr);
    uint64_t n=init_arrsz/8;
    fprintf(stderr,"[init] .init_array: %lu ctor'ов\n",(unsigned long)n);
    for(uint64_t i=0;i<n;i++){
      uint64_t a=arr[i];
      if(a==0 || a==(uint64_t)-1) continue;
      ctor_t c=(ctor_t)a;              // уже отрелоцировано (RELATIVE) -> абсолютный адрес
      if(sigsetjmp(g_jb,1)==0){ c(); ok++; }
      else { skip++; if(skip<=10) fprintf(stderr,"[init] ctor #%lu @0x%lx пропущен (краш)\n",(unsigned long)i,a-(uint64_t)BASE); }
    }
  }
  g_in_init=0;
  fprintf(stderr,"[init] готово: ok=%d skip=%d\n",ok,skip);

  // --- отдать libunity фейковый JavaVM через JNI_OnLoad (0x5c1f92c) ---
  extern void* jni_get_javavm(void);
  extern int jni_seen_count(void);
  typedef int (*jnifn)(void*,void*);
  jnifn jol=(jnifn)(BASE+0x5c1f92c);
  fprintf(stderr,"[jni] JNI_OnLoad(base+0x5c1f92c, fakeVM)...\n");
  int jver=jol(jni_get_javavm(), 0);
  fprintf(stderr,"[jni] JNI_OnLoad вернул 0x%x\n", jver);

  // --- вызвать managed GetFull(): игра сама соберёт реальный arg, перехватим на входе воркера ---
  // В WARDEN-режиме пропускаем целиком: входы уже есть (data4/token), BRK на gateway не ставим.
  if(!warden_mode){
  g_gate_addr=(unsigned long)(BASE+GATEWAY);
  mprotect((void*)(g_gate_addr&~0xfffUL),0x2000,PROT_READ|PROT_WRITE|PROT_EXEC);
  g_gate_orig=*(unsigned int*)g_gate_addr;
  *(unsigned int*)g_gate_addr=0xD4200000;                  // brk #0
  __builtin___clear_cache((char*)g_gate_addr,(char*)g_gate_addr+4);

  // --- il2cpp API (экспорт-стабы) ---
  typedef void* (*fn_p)(void);
  typedef void* (*fn_pp)(void*);
  typedef void* (*fn_ppc)(void*,const char*);
  typedef void* (*fn_pccc)(void*,const char*,const char*);
  typedef void* (*il2init_t)(const char*);
  il2init_t il2cpp_init     =(il2init_t)(BASE+0x68E0E68);
  fn_p   il2_domain_get     =(fn_p)   (BASE+0x68E104C);
  fn_pp  il2_thread_attach  =(fn_pp)  (BASE+0x68E1248);
  fn_ppc il2_assembly_open  =(fn_ppc) (BASE+0x68E1050);  // (domain, name)
  fn_pp  il2_asm_image      =(fn_pp)  (BASE+0x68E0EF0);  // (assembly)
  fn_pccc il2_class_from_name=(fn_pccc)(BASE+0x68E0F14); // (image, ns, name)
  fn_pp  il2_object_new     =(fn_pp)  (BASE+0x68E11F0);  // (klass)
  typedef void (*ctor1_t)(void*);         ctor1_t  ictor =(ctor1_t)(BASE+0xa85e62c);
  typedef void*(*getfull_t)(void*,void*); getfull_t getfull=(getfull_t)(BASE+0xa85e634);

  fprintf(stderr,"[il2cpp] il2cpp_init(\"IL2CPP\")...\n");
  void* dom=0;
  if(sigsetjmp(g_jb,1)==0){ g_in_init=1; dom=il2cpp_init("IL2CPP"); g_in_init=0;
    fprintf(stderr,"[il2cpp] init ret=%p\n", dom);
  } else { g_in_init=0; fprintf(stderr,"[il2cpp] КРАШ в il2cpp_init\n"); }

  // поднять домен/поток и резолвнуть класс через API
  void* klass=0; void* domain=0; void* asmy=0; void* img=0;
  if(sigsetjmp(g_jb,1)==0){
    g_in_init=1;
    domain=il2_domain_get();
    if(domain) il2_thread_attach(domain);
    asmy = domain ? il2_assembly_open(domain, "Axlebolt.Merger.Runtime") : 0;
    if(!asmy && domain) asmy = il2_assembly_open(domain, "Axlebolt.Merger.Runtime.dll");
    img  = asmy ? il2_asm_image(asmy) : 0;
    klass= img  ? il2_class_from_name(img, "Axlebolt.Merger.Warden.Android", "Instance") : 0;
    g_in_init=0;
    fprintf(stderr,"[il2cpp] domain=%p asm=%p img=%p klass=%p\n", domain, asmy, img, klass);
  } else { g_in_init=0; fprintf(stderr,"[il2cpp] КРАШ в резолве класса\n"); }

  fprintf(stderr,"[getfull] klass=%p, пробую GetFull\n", klass);
  void* inst=0;
  if(klass && sigsetjmp(g_jb,1)==0){
    g_in_init=1;                                           // краши внутри -> siglongjmp (не валить процесс)
    inst=il2_object_new(klass);
    ictor(inst);
    void* task=getfull(inst,0);
    g_in_init=0;
    fprintf(stderr,"[getfull] Task=%p | cap_done=%d arg_len=%zu nonce_len=%zu\n",
            task, g_cap_done, strlen(g_cap_arg), strlen(g_cap_nonce));
  } else {
    g_in_init=0;
    fprintf(stderr,"[getfull] КРАШ/нет класса (cap_done=%d arg_len=%zu)\n", g_cap_done, strlen(g_cap_arg));
  }
  // GetFull асинхронный (Task) -> сбор отложен. Зовём нативный _Unwind_GetA(0xa85e5cc)
  // НАПРЯМУЮ: он делает gather+gateway СИНХРОННО (BRK перехватит arg).
  if(klass && !g_cap_done && sigsetjmp(g_jb,1)==0){
    g_in_init=1;
    typedef void*(*unwA_t)(void*);  unwA_t unwA=(unwA_t)(BASE+0xa85e5cc);
    void* r=unwA(0);
    g_in_init=0;
    fprintf(stderr,"[getA] _Unwind_GetA ret=%p | cap_done=%d arg_len=%zu nonce_len=%zu\n",
            r, g_cap_done, strlen(g_cap_arg), strlen(g_cap_nonce));
    // Прочитать возврат _Unwind_GetA как строку (env в base64) и сохранить.
    if(r){
      unsigned char*p=(unsigned char*)r; int L=0; while(p[L] && L<200000) L++;
      fprintf(stderr,"[getA] ret-строка длина=%d\n", L);
      FILE*gf=fopen("/root/cap/getA_env.txt","wb"); if(gf){ fwrite(p,1,L,gf); fclose(gf); }
      fprintf(stderr,"[getA] ret[:96]=");
      for(int i=0;i<96 && p[i];i++) fputc(p[i]>=32&&p[i]<127?p[i]:'.',stderr);
      fprintf(stderr,"\n");
    }
  } else if(klass && !g_cap_done){
    g_in_init=0;
    fprintf(stderr,"[getA] КРАШ в _Unwind_GetA (cap_done=%d)\n", g_cap_done);
  }
  if(g_cap_done){
    fprintf(stderr,"[getfull] REAL nonce='%s'\n", g_cap_nonce);
    fprintf(stderr,"[getfull] REAL arg (len=%zu) [:300]=%.300s\n", strlen(g_cap_arg), g_cap_arg);
    FILE*af=fopen("/root/arg_out.txt","wb"); if(af){fwrite(g_cap_arg,1,strlen(g_cap_arg),af);fclose(af);}
    FILE*nf=fopen("/root/nonce_out.txt","wb"); if(nf){fwrite(g_cap_nonce,1,strlen(g_cap_nonce),nf);fclose(nf);}
  }
  // восстановить инструкцию (если BRK не сработал) и вызвать воркер с реальным arg
  *(unsigned int*)g_gate_addr=g_gate_orig;
  __builtin___clear_cache((char*)g_gate_addr,(char*)g_gate_addr+4);
  } // end if(!warden_mode)
  char* use_arg   = g_cap_done ? g_cap_arg   : payload;
  char* use_nonce = g_cap_done ? g_cap_nonce : nonce;

  typedef void* (*envfn)(void*,void*);
  envfn fn=(envfn)(BASE+GATEWAY);
  fprintf(stderr,"[run] call gateway с %s arg (len=%zu)\n", g_cap_done?"РЕАЛЬНЫМ":"placeholder", strlen(use_arg));
  void* ret=fn(use_arg,use_nonce);
  fprintf(stderr,"[run] вернулось: %p | JNI-слотов вызвано: %d\n", ret, jni_seen_count());
  if(ret){
    unsigned char*p=(unsigned char*)ret;
    int L=0; while(p[L] && L<100000) L++;
    const char* outp = warden_mode ? "/root/cap/warden_out" : "/root/env_out.txt";
    FILE*ef=fopen(outp,"wb"); if(ef){ fwrite(p,1,L,ef); fclose(ef); }
    fprintf(stderr,"[%s] длина=%d, сохранено в %s\n", warden_mode?"warden":"env", L, outp);
    fprintf(stderr,"[env] первые 96 байт: ");
    for(int i=0;i<96;i++) fprintf(stderr,"%02x",p[i]);
    fprintf(stderr,"\n[env] как текст: ");
    for(int i=0;i<96 && p[i];i++) fputc(p[i]>=32&&p[i]<127?p[i]:'.',stderr);
    fprintf(stderr,"\n");
  }
  return 0;
}
