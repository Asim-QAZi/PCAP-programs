#include<stdio.h>
#include<stdlib.h>
#include<pcap/pcap.h>
#include<string.h>
#include<signal.h>

pcap_if_t *listdev=NULL;
pcap_t *handeler=NULL;


void stop(int sig){

    pcap_freealldevs(listdev);
     exit(0);
}

void callback(u_char *user,const struct pcap_pkthdr *h , const u_char *bytes){

          static int count=0;

           printf("\n[PACKET]: %d\n",++count);

}

int main(){

  pcap_if_t *iterate=NULL;

   char errbuf[PCAP_ERRBUF_SIZE]={'\0'};

  int retval=pcap_findalldevs(&listdev,errbuf);


  if(retval<0||listdev==NULL){

      printf("something went wrong....");

  }

  for(iterate=listdev;iterate;iterate=iterate->next){

          printf("\n%s\n",iterate->name);

  }

  char name[20];

   printf("\nSELECT NAME\n");

   scanf("%s",name);

   for(iterate=listdev;iterate;iterate=iterate->next){

       if(strcmp(iterate->name,name)==0){

            printf("found");
            break;

       }

   }

   handeler=pcap_open_live(iterate->name,2000,1,100,errbuf);

   pcap_loop(handeler,0,callback,NULL);

   pcap_freealldevs(listdev);

   pcap_close(handeler);

   return 0;

}
