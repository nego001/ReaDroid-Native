/* Host-only JNI shim. Not part of Android build.sh or hex symbol allowlist. */
#include <stdint.h>
#include <stddef.h>
#include <stdlib.h>
#include "com_readroid_app_NativeControlFlowBridge.h"
#define INPUT_MAX 4096
#define OUTPUT_MAX (32+INPUT_MAX*24+INPUT_MAX*3*16)
extern int32_t nd_cf_abi_version(void);
extern int32_t nd_cf_decode(const uint8_t *,size_t,uint32_t,uint64_t,uint8_t *,size_t);
static void fail(JNIEnv *env,const char *name,const char *message){
    if((*env)->ExceptionCheck(env))return;
    jclass type=(*env)->FindClass(env,name);
    if(type){(*env)->ThrowNew(env,type,message);(*env)->DeleteLocalRef(env,type);}
}
JNIEXPORT jint JNICALL Java_com_readroid_app_NativeControlFlowBridge_abiVersion(JNIEnv *env,jclass cls){
    (void)env;(void)cls;return (jint)nd_cf_abi_version();
}
JNIEXPORT jbyteArray JNICALL Java_com_readroid_app_NativeControlFlowBridge_nativeDecode(JNIEnv *env,jclass cls,jbyteArray input,jint arch,jlong pc){
    (void)cls;
    if(!input||arch<1||arch>5){fail(env,"java/lang/IllegalArgumentException","invalid NDCF request");return NULL;}
    jsize n=(*env)->GetArrayLength(env,input);
    if(n<=0||n>INPUT_MAX){fail(env,"java/lang/IllegalArgumentException","invalid NDCF input length");return NULL;}
    uint8_t bytes[INPUT_MAX];
    (*env)->GetByteArrayRegion(env,input,0,n,(jbyte*)bytes);
    if((*env)->ExceptionCheck(env))return NULL;
    uint8_t *out=malloc(OUTPUT_MAX);
    if(!out){fail(env,"java/lang/OutOfMemoryError","NDCF output allocation");return NULL;}
    int32_t size=nd_cf_decode(bytes,(size_t)n,(uint32_t)arch,(uint64_t)pc,out,OUTPUT_MAX);
    if(size<32||size>OUTPUT_MAX){
        free(out);
        fail(env,size==-1?"java/lang/IllegalArgumentException":"java/lang/IllegalStateException","native NDCF decode rejected");
        return NULL;
    }
    jbyteArray result=(*env)->NewByteArray(env,(jsize)size);
    if(result){(*env)->SetByteArrayRegion(env,result,0,(jsize)size,(const jbyte*)out);}
    free(out);
    if((*env)->ExceptionCheck(env))return NULL;
    return result;
}
