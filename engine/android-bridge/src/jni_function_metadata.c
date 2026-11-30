/* Isolated NDFN host JNI shim. */
#include <stdint.h>
#include <stddef.h>
#include <stdlib.h>
#include "com_readroid_app_NativeFunctionBridge.h"
#define OUTPUT_MAX (72+128*48)
extern int32_t nd_fn_abi_version(void);
extern int32_t nd_fn_page(const uint8_t *,size_t,uint32_t,uint64_t,const uint64_t *,size_t,uint32_t,uint32_t,uint32_t,uint32_t,uint8_t *,size_t);
static void fail(JNIEnv *env,const char *name,const char *message){
    if((*env)->ExceptionCheck(env))return;
    jclass type=(*env)->FindClass(env,name);
    if(type){(*env)->ThrowNew(env,type,message);(*env)->DeleteLocalRef(env,type);}
}
JNIEXPORT jint JNICALL Java_com_readroid_app_NativeFunctionBridge_abiVersion(JNIEnv *env,jclass cls){
    (void)env;(void)cls;return (jint)nd_fn_abi_version();
}
JNIEXPORT jbyteArray JNICALL Java_com_readroid_app_NativeFunctionBridge_nativePage(JNIEnv *env,jclass cls,jbyteArray input,jint arch,jlong pc,jlongArray seeds,jint mode,jint owner,jint start,jint limit){
    (void)cls;
    if(!input||!seeds||arch<1||arch>5||mode<1||mode>10||owner<0||owner>4096||start<0||start>196608||limit<1||limit>128){fail(env,"java/lang/IllegalArgumentException","invalid NDFN request");return NULL;}
    jsize n=(*env)->GetArrayLength(env,input),count=(*env)->GetArrayLength(env,seeds);
    if(n<=0||n>4096||count>128){fail(env,"java/lang/IllegalArgumentException","invalid NDFN input length");return NULL;}
    uint8_t bytes[4096];jlong seed_java[128];uint64_t seed_native[128];
    (*env)->GetByteArrayRegion(env,input,0,n,(jbyte*)bytes);
    if((*env)->ExceptionCheck(env))return NULL;
    if(count>0)(*env)->GetLongArrayRegion(env,seeds,0,count,seed_java);
    if((*env)->ExceptionCheck(env))return NULL;
    for(jsize i=0;i<count;i++)seed_native[i]=(uint64_t)seed_java[i];
    uint8_t *out=malloc(OUTPUT_MAX);
    if(!out){fail(env,"java/lang/OutOfMemoryError","NDFN allocation");return NULL;}
    int32_t size=nd_fn_page(bytes,(size_t)n,(uint32_t)arch,(uint64_t)pc,seed_native,(size_t)count,(uint32_t)mode,(uint32_t)owner,(uint32_t)start,(uint32_t)limit,out,OUTPUT_MAX);
    if(size<72||size>OUTPUT_MAX){free(out);fail(env,size==-1?"java/lang/IllegalArgumentException":"java/lang/IllegalStateException","native NDFN rejected");return NULL;}
    jbyteArray result=(*env)->NewByteArray(env,(jsize)size);
    if(result)(*env)->SetByteArrayRegion(env,result,0,(jsize)size,(const jbyte*)out);
    free(out);if((*env)->ExceptionCheck(env))return NULL;return result;
}
