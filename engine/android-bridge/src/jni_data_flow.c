/* Isolated NDDF host JNI shim. */
#include <stdint.h>
#include <stddef.h>
#include <stdlib.h>
#include "com_readroid_app_NativeDataFlowBridge.h"
#define OUTPUT_MAX (64+128*48)
extern int32_t nd_df_abi_version(void);
extern int32_t nd_df_page(const uint8_t *,size_t,uint32_t,uint64_t,uint32_t,uint32_t,uint32_t,uint32_t,uint8_t *,size_t);
static void fail(JNIEnv *env,const char *name,const char *message){
    if((*env)->ExceptionCheck(env))return;
    jclass type=(*env)->FindClass(env,name);
    if(type){(*env)->ThrowNew(env,type,message);(*env)->DeleteLocalRef(env,type);}
}
JNIEXPORT jint JNICALL Java_com_readroid_app_NativeDataFlowBridge_abiVersion(JNIEnv *env,jclass cls){
    (void)env;(void)cls;return (jint)nd_df_abi_version();
}
JNIEXPORT jbyteArray JNICALL Java_com_readroid_app_NativeDataFlowBridge_nativePage(JNIEnv *env,jclass cls,jbyteArray input,jint arch,jlong pc,jint mode,jint owner,jint start,jint limit){
    (void)cls;
    if(!input||arch<1||arch>5||mode<1||mode>10||owner<0||owner>4096||start<0||start>262144||limit<1||limit>128){fail(env,"java/lang/IllegalArgumentException","invalid NDDF query");return NULL;}
    jsize n=(*env)->GetArrayLength(env,input);
    if(n<=0||n>4096){fail(env,"java/lang/IllegalArgumentException","invalid NDDF input");return NULL;}
    uint8_t bytes[4096];
    (*env)->GetByteArrayRegion(env,input,0,n,(jbyte*)bytes);
    if((*env)->ExceptionCheck(env))return NULL;
    uint8_t *out=malloc(OUTPUT_MAX);
    if(!out){fail(env,"java/lang/OutOfMemoryError","NDDF output");return NULL;}
    int32_t size=nd_df_page(bytes,(size_t)n,(uint32_t)arch,(uint64_t)pc,(uint32_t)mode,(uint32_t)owner,(uint32_t)start,(uint32_t)limit,out,OUTPUT_MAX);
    if(size<64||size>OUTPUT_MAX){free(out);fail(env,size==-4?"com/readroid/app/NativeDataFlowBridge$BudgetExceeded":size==-1?"java/lang/IllegalArgumentException":"java/lang/IllegalStateException",size==-4?"NDDF analysis budget exceeded":"native NDDF rejected");return NULL;}
    jbyteArray result=(*env)->NewByteArray(env,(jsize)size);
    if(result)(*env)->SetByteArrayRegion(env,result,0,(jsize)size,(const jbyte*)out);
    free(out);if((*env)->ExceptionCheck(env))return NULL;return result;
}
