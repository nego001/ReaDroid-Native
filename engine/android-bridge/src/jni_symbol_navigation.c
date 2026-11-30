/* Host-only Declared symbol JNI. Bounded heap copies; no pinned JVM arrays. */
#include <stdint.h>
#include <stddef.h>
#include <stdlib.h>
#include "com_readroid_app_NativeSymbolBridge.h"
#define INPUT_MAX (8*1024*1024)
#define OUTPUT_MAX (64*1024)
extern int32_t nd_sym_abi_version(void);
extern int32_t nd_sym_catalog(const uint8_t *,size_t,uint8_t *,size_t);
extern int32_t nd_sym_page(const uint8_t *,size_t,uint32_t,uint32_t,uint64_t,uint32_t,uint8_t *,size_t);
static void fail(JNIEnv *env,const char *name,const char *message){
    if((*env)->ExceptionCheck(env))return;
    jclass type=(*env)->FindClass(env,name);
    if(type){(*env)->ThrowNew(env,type,message);(*env)->DeleteLocalRef(env,type);}
}
static jbyteArray call(JNIEnv *env,jbyteArray input,int window,jint format,jint section,jlong relative,jint length){
    if(!input||(window&&(format<1||format>2||section<0||relative<0||length<=0||length>128))){
        fail(env,"java/lang/IllegalArgumentException","invalid executable request");return NULL;
    }
    jsize n=(*env)->GetArrayLength(env,input);
    if(n<=0||n>INPUT_MAX){fail(env,"java/lang/IllegalArgumentException","invalid executable snapshot");return NULL;}
    uint8_t *bytes=malloc((size_t)n),*out=malloc(OUTPUT_MAX);
    if(!bytes||!out){free(bytes);free(out);fail(env,"java/lang/OutOfMemoryError","executable bridge allocation");return NULL;}
    (*env)->GetByteArrayRegion(env,input,0,n,(jbyte*)bytes);
    if((*env)->ExceptionCheck(env)){free(bytes);free(out);return NULL;}
    int32_t size=window?nd_sym_page(bytes,(size_t)n,(uint32_t)format,(uint32_t)section,(uint64_t)relative,(uint32_t)length,out,OUTPUT_MAX):
        nd_sym_catalog(bytes,(size_t)n,out,OUTPUT_MAX);
    free(bytes);
    if(size<(window?40:16)||size>OUTPUT_MAX){
        free(out);fail(env,size==-1?"java/lang/IllegalArgumentException":"java/lang/IllegalStateException","native executable request rejected");return NULL;
    }
    jbyteArray result=(*env)->NewByteArray(env,(jsize)size);
    if(result)(*env)->SetByteArrayRegion(env,result,0,(jsize)size,(const jbyte*)out);
    free(out);
    if((*env)->ExceptionCheck(env))return NULL;
    return result;
}
JNIEXPORT jint JNICALL Java_com_readroid_app_NativeSymbolBridge_abiVersion(JNIEnv *env,jclass cls){
    (void)env;(void)cls;return (jint)nd_sym_abi_version();
}
JNIEXPORT jbyteArray JNICALL Java_com_readroid_app_NativeSymbolBridge_nativeCatalog(JNIEnv *env,jclass cls,jbyteArray input){
    (void)cls;return call(env,input,0,0,0,0,0);
}
JNIEXPORT jbyteArray JNICALL Java_com_readroid_app_NativeSymbolBridge_nativePage(JNIEnv *env,jclass cls,jbyteArray input,jint format,jint section,jlong relative,jint length,jint state){
    (void)cls;return call(env,input,1,format,section,relative,length);
}
