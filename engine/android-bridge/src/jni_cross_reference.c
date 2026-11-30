/* Host-only JNI shim. Not part of Android build.sh or hex symbol allowlist. */
#include <stdint.h>
#include <stddef.h>
#include <stdlib.h>
#include "com_readroid_app_NativeReferenceBridge.h"
#define INPUT_MAX 4096
#define OUTPUT_MAX (64+128*32)
extern int32_t nd_xr_abi_version(void);
extern int32_t nd_xr_page(const uint8_t *,size_t,uint32_t,uint64_t,uint32_t,uint32_t,uint64_t,uint32_t,uint32_t,uint8_t *,size_t);
static void fail(JNIEnv *env,const char *name,const char *message){
    if((*env)->ExceptionCheck(env))return;
    jclass type=(*env)->FindClass(env,name);
    if(type){(*env)->ThrowNew(env,type,message);(*env)->DeleteLocalRef(env,type);}
}
JNIEXPORT jint JNICALL Java_com_readroid_app_NativeReferenceBridge_abiVersion(JNIEnv *env,jclass cls){
    (void)env;(void)cls;return (jint)nd_xr_abi_version();
}
JNIEXPORT jbyteArray JNICALL Java_com_readroid_app_NativeReferenceBridge_nativePage(JNIEnv *env,jclass cls,jbyteArray input,jint arch,jlong pc,jint mode,jint segment,jlong key,jint start,jint limit){
    (void)cls;
    if(!input||arch<1||arch>5||mode<1||mode>6||segment<0||segment>6||start<0||start>36864||limit<1||limit>128){fail(env,"java/lang/IllegalArgumentException","invalid NDXR request");return NULL;}
    jsize n=(*env)->GetArrayLength(env,input);
    if(n<=0||n>INPUT_MAX){fail(env,"java/lang/IllegalArgumentException","invalid NDXR input length");return NULL;}
    uint8_t bytes[INPUT_MAX];
    (*env)->GetByteArrayRegion(env,input,0,n,(jbyte*)bytes);
    if((*env)->ExceptionCheck(env))return NULL;
    uint8_t *out=malloc(OUTPUT_MAX);
    if(!out){fail(env,"java/lang/OutOfMemoryError","NDXR output allocation");return NULL;}
    int32_t size=nd_xr_page(bytes,(size_t)n,(uint32_t)arch,(uint64_t)pc,(uint32_t)mode,(uint32_t)segment,(uint64_t)key,(uint32_t)start,(uint32_t)limit,out,OUTPUT_MAX);
    if(size<64||size>OUTPUT_MAX){
        free(out);
        fail(env,size==-1?"java/lang/IllegalArgumentException":"java/lang/IllegalStateException","native NDXR decode rejected");
        return NULL;
    }
    jbyteArray result=(*env)->NewByteArray(env,(jsize)size);
    if(result){(*env)->SetByteArrayRegion(env,result,0,(jsize)size,(const jbyte*)out);}
    free(out);
    if((*env)->ExceptionCheck(env))return NULL;
    return result;
}
