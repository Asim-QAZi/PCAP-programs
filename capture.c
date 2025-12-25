#include<stdio.h>
#include<pcap/pcap.h>
#include<signal.h>
#include<string.h>
#include<stdlib.h>
 pcap_if_t *listdev=NULL;
 pcap_t *handeler=NULL;


void callback(u_char *user,const struct pcap_pkthdr *h,const u_char *bytes){

   static int count=1;

   printf("[COUNT]:%d\n",count++);


}

void stop(int sig){

   pcap_freealldevs(listdev);
   pcap_close(handeler);
   exit(0);
}

int main(){


 struct pcap_if *iterate;


  char errbuf[PCAP_ERRBUF_SIZE]={'\0'};

  printf("\navailable interfaces\n");

  pcap_findalldevs(&listdev,errbuf);

  if(listdev==NULL){
          printf("failed");
          exit(0);
  }

  for(iterate=listdev;iterate;iterate=iterate->next){


           printf("\n%s\n",iterate->name);


  }

  char iname[50];
  printf("\nEnter interface name\n");

  scanf("%s",iname);
//  fgets(iname,sizeof(iname),stdin);

  signal(SIGINT,stop);

  for(iterate=listdev;iterate;iterate=iterate->next){

      if(strcmp(iterate->name,iname)==0){
            break;
      }

  }

  if(iterate==NULL){
      printf("\nwrong interface\n");
      return 1;
  }

  handeler = pcap_open_live(iterate->name,2000,1,100,errbuf);

  if(handeler==NULL){
     printf("failed");
  }

  pcap_loop(handeler,0,callback,NULL);

  pcap_freealldevs(listdev);
  pcap_close(handeler);

}
